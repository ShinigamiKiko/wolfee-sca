package httphandler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
	"sca-go/internal/service"
)

func TestWriteCycloneDXVEX(t *testing.T) {
	findings := []domain.Finding{
		{
			UUID:             "f1",
			ComponentName:    "left-pad",
			ComponentVersion: "1.0.0",
			ComponentPurl:    "pkg:npm/left-pad@1.0.0",
			AnalysisState:    "NOT_AFFECTED",
			AnalysisComment:  "not reachable",
			Vulnerability: domain.Vulnerability{
				ID: "CVE-2020-0001", Severity: "high", Summary: "bad thing",
				CVSS3: 7.5, CVSS3Vector: "CVSS:3.1/AV:N", FixAvailable: true, FixedVersion: "1.0.1",
			},
		},
		{
			UUID:             "f2",
			ComponentName:    "acme",
			ComponentVersion: "2.0.0",
			AnalysisState:    "ACCEPTED_RISK",
			Vulnerability:    domain.Vulnerability{ID: "GHSA-xxxx", Severity: "critical"},
		},
		{
			UUID:          "f3",
			ComponentName: "quiet",
			Suppressed:    true,
			Vulnerability: domain.Vulnerability{ID: "CVE-2019-9999", Severity: "low"},
		},
	}

	rec := httptest.NewRecorder()
	writeCycloneDXVEX(rec, "proj-uuid", findings)

	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/vnd.cyclonedx+json") {
		t.Fatalf("unexpected content-type: %q", ct)
	}

	var doc struct {
		BOMFormat       string `json:"bomFormat"`
		SpecVersion     string `json:"specVersion"`
		Vulnerabilities []struct {
			ID       string                                      `json:"id"`
			Ratings  []struct{ Severity, Method, Vector string } `json:"ratings"`
			Affects  []struct{ Ref string }                      `json:"affects"`
			Analysis *struct {
				State    string   `json:"state"`
				Response []string `json:"response"`
				Detail   string   `json:"detail"`
			} `json:"analysis"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" {
		t.Fatalf("bad header: %+v", doc)
	}
	if len(doc.Vulnerabilities) != 3 {
		t.Fatalf("expected 3 vulns, got %d", len(doc.Vulnerabilities))
	}

	v1 := doc.Vulnerabilities[0]
	if v1.Analysis == nil || v1.Analysis.State != "not_affected" {
		t.Fatalf("f1 analysis state wrong: %+v", v1.Analysis)
	}
	if len(v1.Ratings) != 1 || v1.Ratings[0].Method != "CVSSv31" {
		t.Fatalf("f1 rating wrong: %+v", v1.Ratings)
	}
	if len(v1.Affects) != 1 || v1.Affects[0].Ref != "pkg:npm/left-pad@1.0.0" {
		t.Fatalf("f1 affects wrong: %+v", v1.Affects)
	}

	v2 := doc.Vulnerabilities[1]
	if v2.Analysis == nil || v2.Analysis.State != "exploitable" ||
		len(v2.Analysis.Response) != 1 || v2.Analysis.Response[0] != "will_not_fix" {
		t.Fatalf("f2 analysis wrong: %+v", v2.Analysis)
	}
	if v2.Affects[0].Ref != "acme@2.0.0" {
		t.Fatalf("f2 affects ref wrong: %+v", v2.Affects)
	}

	v3 := doc.Vulnerabilities[2]
	if v3.Analysis == nil || v3.Analysis.State != "not_affected" {
		t.Fatalf("f3 suppressed should map to not_affected: %+v", v3.Analysis)
	}
}

func TestVEXStateRoundTrip(t *testing.T) {
	// Every state analysisStateToVEX can emit must map back to the same
	// internal state via vexStateToAnalysis.
	for _, in := range []string{"EXPLOITABLE", "NOT_AFFECTED", "FALSE_POSITIVE", "IN_TRIAGE", "ACCEPTED_RISK"} {
		vexState, resp, ok := analysisStateToVEX(in)
		if !ok {
			t.Fatalf("analysisStateToVEX(%q) not ok", in)
		}
		back, ok := vexStateToAnalysis(vexState, resp)
		if !ok || back != in {
			t.Fatalf("round-trip %q -> (%q,%v) -> %q (ok=%v)", in, vexState, resp, back, ok)
		}
	}

	if _, ok := vexStateToAnalysis("resolved", nil); ok {
		t.Fatalf("unknown VEX state should not map to an internal state")
	}
}

func TestImportCycloneDXVEXAppliesAnalysis(t *testing.T) {
	stores := service.Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := service.New(stores, vulnScanner{}, testRules{})
	h := &Handler{svc: svc, authEnabled: false}

	// UUID-shaped id so resolveProjectID short-circuits without a lookup.
	projectUUID := "11111111-1111-1111-1111-111111111111"
	if err := stores.Projects.Create(context.Background(), domain.Project{
		UUID: projectUUID, Name: "veximport", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}

	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"a","version":"1.0.0","purl":"pkg:npm/a@1.0.0"}]}`)
	up, err := svc.UploadBOM(context.Background(), projectUUID, raw)
	if err != nil {
		t.Fatalf("upload bom: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("process job: %v", err)
	}

	before, err := stores.Findings.ListByBOM(context.Background(), up.BOMUUID)
	if err != nil || len(before) == 0 {
		t.Fatalf("expected findings after scan, len=%d err=%v", len(before), err)
	}
	vulnID := before[0].Vulnerability.ID

	vex := `{"bomFormat":"CycloneDX","specVersion":"1.5","vulnerabilities":[{"id":"` + vulnID +
		`","analysis":{"state":"not_affected","detail":"not reachable per vendor VEX"}}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/finding/project/"+projectUUID+"/import",
		bytes.NewBufferString(vex))
	rec := httptest.NewRecorder()
	h.handleFindingsByProject(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", rec.Code, rec.Body.String())
	}
	var res struct {
		Applied      int      `json:"applied"`
		MatchedVulns int      `json:"matchedVulns"`
		Skipped      int      `json:"skipped"`
		Unmatched    []string `json:"unmatched"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("bad response json: %v", err)
	}
	if res.Applied != 1 || res.MatchedVulns != 1 {
		t.Fatalf("unexpected import result: %+v", res)
	}

	after, err := stores.Findings.ListByBOM(context.Background(), up.BOMUUID)
	if err != nil || len(after) == 0 {
		t.Fatalf("list after import: len=%d err=%v", len(after), err)
	}
	if after[0].AnalysisState != "NOT_AFFECTED" {
		t.Fatalf("analysis state not applied, got %q", after[0].AnalysisState)
	}
	if after[0].AnalysisComment != "not reachable per vendor VEX" {
		t.Fatalf("analysis comment not applied, got %q", after[0].AnalysisComment)
	}

	audit, err := stores.AnalysisAudit.ListByFinding(context.Background(), after[0].UUID)
	if err != nil || len(audit) == 0 {
		t.Fatalf("expected audit trail entry, len=%d err=%v", len(audit), err)
	}
}

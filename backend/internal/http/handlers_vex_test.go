package httphandler

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"sca-go/internal/domain"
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

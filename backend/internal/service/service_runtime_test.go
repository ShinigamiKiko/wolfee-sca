package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

type fakeScanner struct {
	scan func(system, name, version string) (ScanResult, error)
}

func (f fakeScanner) Scan(_ context.Context, system, name, version string) (ScanResult, error) {
	return f.scan(system, name, version)
}

type passRules struct{}

func (passRules) EvaluatePreScan(_ string, _ domain.RulesConfig) domain.GateResult {
	return domain.GateResult{Gate: "pass", FinalAction: "allow", Pipeline: "passed"}
}
func (passRules) EvaluatePostScan(_ []domain.Vulnerability, _ bool, _ bool, _ domain.RulesConfig, base domain.GateResult) domain.GateResult {
	return base
}

type failingRulesRepo struct{}

func (failingRulesRepo) Get(context.Context) (domain.RulesConfig, error) {
	return domain.RulesConfig{}, errors.New("rules unavailable")
}
func (failingRulesRepo) Save(context.Context, domain.RulesConfig) error { return nil }
func (failingRulesRepo) GetForProject(context.Context, string) (domain.RulesConfig, error) {
	return domain.RulesConfig{}, errors.New("rules unavailable")
}
func (failingRulesRepo) SaveForProject(context.Context, string, domain.RulesConfig) error { return nil }

func newTestStores(rules repository.RulesRepository) Stores {
	return Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         rules,
	}
}

func seedProject(t *testing.T, stores Stores, projectUUID string) {
	t.Helper()
	err := stores.Projects.Create(context.Background(), domain.Project{
		UUID:      projectUUID,
		Name:      "demo",
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}
}

func bomJSON(components ...map[string]string) []byte {
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.4",
		"components":  components,
	}
	b, _ := json.Marshal(doc)
	return b
}

func TestProcessJobMarksPartialWhenSomeComponentsFail(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "p1")
	svc := New(stores, fakeScanner{scan: func(_, name, _ string) (ScanResult, error) {
		if name == "bad" {
			return ScanResult{}, errors.New("scan failed")
		}
		return ScanResult{
			Vulnerabilities: []domain.Vulnerability{{
				ID:       "CVE-2026-0001",
				CVE:      "CVE-2026-0001",
				Severity: "HIGH",
			}},
		}, nil
	}}, passRules{})

	raw := bomJSON(
		map[string]string{"name": "good", "version": "1.0.0", "purl": "pkg:npm/good@1.0.0"},
		map[string]string{"name": "bad", "version": "1.0.0", "purl": "pkg:npm/bad@1.0.0"},
	)
	res, err := svc.UploadBOM(context.Background(), "p1", raw)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}

	processed, err := svc.ProcessNextJob(context.Background())
	if err != nil || !processed {
		t.Fatalf("process next job: processed=%v err=%v", processed, err)
	}

	bom, err := stores.BOMs.GetByID(context.Background(), res.BOMUUID)
	if err != nil {
		t.Fatalf("get bom: %v", err)
	}
	if bom.Status != domain.BOMStatusPartial {
		t.Fatalf("expected PARTIAL, got %s", bom.Status)
	}
}

func TestProcessJobMarksFailedOnFatalImportFailure(t *testing.T) {
	stores := newTestStores(failingRulesRepo{})
	seedProject(t, stores, "p2")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		return ScanResult{}, nil
	}}, passRules{})

	res, err := svc.UploadBOM(context.Background(), "p2", bomJSON(
		map[string]string{"name": "pkg", "version": "1.0.0", "purl": "pkg:npm/pkg@1.0.0"},
	))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}

	processed, err := svc.ProcessNextJob(context.Background())
	if err == nil || !processed {
		t.Fatalf("expected fatal processing error, processed=%v err=%v", processed, err)
	}

	bom, err := stores.BOMs.GetByID(context.Background(), res.BOMUUID)
	if err != nil {
		t.Fatalf("get bom: %v", err)
	}
	if bom.Status != domain.BOMStatusFailed {
		t.Fatalf("expected FAILED, got %s", bom.Status)
	}
}

func TestRescanSameBOMDoesNotDuplicateFindings(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "p3")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		return ScanResult{
			Vulnerabilities: []domain.Vulnerability{{
				ID:       "CVE-2026-0002",
				CVE:      "CVE-2026-0002",
				Severity: "MEDIUM",
			}},
		}, nil
	}}, passRules{})

	res, err := svc.UploadBOM(context.Background(), "p3", bomJSON(
		map[string]string{"name": "pkg", "version": "1.0.0", "purl": "pkg:npm/pkg@1.0.0"},
	))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("first process: %v", err)
	}

	before, err := stores.Findings.ListByBOM(context.Background(), res.BOMUUID)
	if err != nil {
		t.Fatalf("list before rescan: %v", err)
	}
	if len(before) == 0 {
		t.Fatalf("expected findings after first scan")
	}

	err = stores.Jobs.Create(context.Background(), domain.Job{
		UUID:            "job-rescan",
		ProjectUUID:     "p3",
		BOMUUID:         res.BOMUUID,
		PreviousBOMUUID: res.BOMUUID,
		Status:          domain.JobPending,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create rescan job: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("rescan process: %v", err)
	}

	after, err := stores.Findings.ListByBOM(context.Background(), res.BOMUUID)
	if err != nil {
		t.Fatalf("list after rescan: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("expected findings count preserved on rescan, before=%d after=%d", len(before), len(after))
	}
}

func TestRescanCarriesForwardSuppressionForUnchangedFinding(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "p5")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		return ScanResult{
			Vulnerabilities: []domain.Vulnerability{{
				ID:       "CVE-2026-0999",
				CVE:      "CVE-2026-0999",
				Severity: "HIGH",
			}},
		}, nil
	}}, passRules{})

	res, err := svc.UploadBOM(context.Background(), "p5", bomJSON(
		map[string]string{"name": "pkg", "version": "1.0.0", "purl": "pkg:npm/pkg@1.0.0"},
	))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("first process: %v", err)
	}

	before, err := stores.Findings.ListByBOM(context.Background(), res.BOMUUID)
	if err != nil || len(before) != 1 {
		t.Fatalf("list before rescan: len=%d err=%v", len(before), err)
	}

	if err := svc.UpdateFindingAnalysis(context.Background(), "p5", before[0].UUID, UpdateAnalysisRequest{
		State:   "FALSE_POSITIVE",
		Comment: "known test finding",
		Author:  "qa",
	}); err != nil {
		t.Fatalf("update analysis: %v", err)
	}

	if err := stores.Jobs.Create(context.Background(), domain.Job{
		UUID:            "job-rescan-carry",
		ProjectUUID:     "p5",
		BOMUUID:         res.BOMUUID,
		PreviousBOMUUID: res.BOMUUID,
		Status:          domain.JobPending,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create rescan job: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("rescan process: %v", err)
	}

	after, err := stores.Findings.ListByBOM(context.Background(), res.BOMUUID)
	if err != nil || len(after) != 1 {
		t.Fatalf("list after rescan: len=%d err=%v", len(after), err)
	}
	got := after[0]
	if got.Delta != domain.DeltaUnchanged {
		t.Fatalf("expected unchanged delta, got %s", got.Delta)
	}
	if got.AnalysisState != "FALSE_POSITIVE" || !got.Suppressed {
		t.Fatalf("expected suppression to carry forward, state=%s suppressed=%v", got.AnalysisState, got.Suppressed)
	}
	if got.AnalysisComment != "known test finding" || got.AnalysisBy != "qa" || got.AnalysisAt == nil {
		t.Fatalf("expected analysis metadata to carry forward, got comment=%q by=%q at=%v", got.AnalysisComment, got.AnalysisBy, got.AnalysisAt)
	}
}

func TestExtractFixVersionHandlesAmbiguousAndRangeStrings(t *testing.T) {
	tests := []struct {
		in      string
		wantVer string
		wantOK  bool
	}{
		{in: "upgrade to 1.2.3", wantVer: "1.2.3", wantOK: true},
		{in: ">=1.2.3", wantVer: "", wantOK: false},
		{in: "1.2.3 or later", wantVer: "", wantOK: false},
		{in: "no fix planned", wantVer: "", wantOK: false},
		{in: "upgrade to 1.2.3, 1.2.4", wantVer: "1.2.3", wantOK: true},
	}
	for _, tc := range tests {
		gotVer, gotOK := extractFixVersion(tc.in)
		if gotVer != tc.wantVer || gotOK != tc.wantOK {
			t.Fatalf("extractFixVersion(%q)=%q,%v want %q,%v", tc.in, gotVer, gotOK, tc.wantVer, tc.wantOK)
		}
	}
}

func TestDeduplicateVulnsMergesAliasesRefsAndSeverity(t *testing.T) {
	in := []domain.Vulnerability{
		{
			ID:       "GHSA-1111-2222-3333",
			GHSA:     "GHSA-1111-2222-3333",
			Aliases:  []string{"CVE-2026-4242"},
			Refs:     []string{"https://a", "https://a"},
			Severity: "MEDIUM",
		},
		{
			ID:       "CVE-2026-4242",
			CVE:      "CVE-2026-4242",
			Aliases:  []string{"OSV-2026-1"},
			Refs:     []string{"https://b"},
			Severity: "CRITICAL",
		},
	}

	out := deduplicateVulns(in)
	if len(out) != 1 {
		t.Fatalf("expected 1 merged vuln, got %d", len(out))
	}
	v := out[0]
	if v.Severity != "CRITICAL" {
		t.Fatalf("expected strongest severity CRITICAL, got %s", v.Severity)
	}
	if len(v.Refs) != 2 {
		t.Fatalf("expected unique refs merge, got %v", v.Refs)
	}
	for _, a := range v.Aliases {
		if a == v.ID || a == v.CVE || a == v.GHSA {
			t.Fatalf("aliases should not duplicate primary IDs, got %v", v.Aliases)
		}
	}
}

func TestProcessJobIgnoreRuleSkipsScanDuringBOMUpload(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "p4")

	cfg := domain.DefaultRulesConfig()
	cfg.Ignores = []domain.IgnoreEntry{
		{ID: "lodash", Action: "ignore", Scope: "все проекты"},
	}
	if err := stores.Rules.Save(context.Background(), cfg); err != nil {
		t.Fatalf("save rules: %v", err)
	}

	calls := 0
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		calls++
		return ScanResult{}, errors.New("scanner should not be called for ignored package")
	}}, NewRulesEngineAdapter())

	res, err := svc.UploadBOM(context.Background(), "p4", bomJSON(
		map[string]string{"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"},
	))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("process next job: %v", err)
	}

	if calls != 0 {
		t.Fatalf("expected scanner not to be called, got %d", calls)
	}

	bom, err := stores.BOMs.GetByID(context.Background(), res.BOMUUID)
	if err != nil {
		t.Fatalf("get bom: %v", err)
	}
	if bom.Status != domain.BOMStatusActive {
		t.Fatalf("expected ACTIVE status, got %s", bom.Status)
	}
	if bom.Summary == nil {
		t.Fatalf("expected summary to be saved")
	}
	if bom.Summary.SkippedComponents != 1 {
		t.Fatalf("expected skippedComponents=1, got %d", bom.Summary.SkippedComponents)
	}
	if bom.Summary.ScanFailedComponents != 0 {
		t.Fatalf("expected scanFailedComponents=0, got %d", bom.Summary.ScanFailedComponents)
	}
}

package httphandler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
	"sca-go/internal/service"
)

func TestBranchQualityGateEndpointUsesRequestedBranch(t *testing.T) {
	ctx := context.Background()
	stores := service.Stores{
		Projects: repository.NewMemProjectRepo(), Branches: repository.NewMemProjectBranchRepo(),
		BOMs: repository.NewMemBOMRepo(), Components: repository.NewMemComponentRepo(),
		Findings: repository.NewMemFindingRepo(), AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs: repository.NewMemJobRepo(), Rules: repository.NewMemRulesRepo(),
	}
	projectUUID := "11111111-1111-1111-1111-111111111111"
	now := time.Now().UTC()
	if err := stores.Projects.Create(ctx, domain.Project{UUID: projectUUID, Name: "gate", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	branch := domain.ProjectBranch{UUID: "branch-mr", ProjectUUID: projectUUID, Name: "MR-17", IsDefault: true, CreatedAt: now, LastActivityAt: now}
	if err := stores.Branches.Create(ctx, branch); err != nil {
		t.Fatal(err)
	}
	if err := stores.BOMs.Save(ctx, domain.BOM{UUID: "bom-mr", ProjectUUID: projectUUID, BranchUUID: branch.UUID, Status: domain.BOMStatusActive, UploadedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := stores.Findings.SaveBatch(ctx, []domain.Finding{{UUID: "finding-mr", ProjectUUID: projectUUID, BOMUUID: "bom-mr", ComponentName: "pkg", ComponentVersion: "1", Vulnerability: domain.Vulnerability{ID: "CVE-2099-17", Severity: "HIGH"}, Gate: "block", FoundAt: now}}); err != nil {
		t.Fatal(err)
	}

	h := New(service.New(stores, testScanner{}, testRules{}))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/quality-gate/project/"+projectUUID+"?branch=MR-17", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var response domain.BranchQualityGate
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Branch.Name != "MR-17" || response.Gate != "block" || response.BlockingFindings != 1 {
		t.Fatalf("unexpected response: %+v", response)
	}
}

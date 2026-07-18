package httphandler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
	"sca-go/internal/service"
)

func TestProjectBranchCreateAndListAPI(t *testing.T) {
	stores := service.Stores{
		Projects: repository.NewMemProjectRepo(),
		Branches: repository.NewMemProjectBranchRepo(),
		BOMs:     repository.NewMemBOMRepo(),
		Jobs:     repository.NewMemJobRepo(),
	}
	svc := service.New(stores, testScanner{}, testRules{})
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "branch-api-project"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	h := New(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	path := "/api/v1/project/" + project.UUID + "/branches"
	createReq := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"name":"release/2.1"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	mux.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d body=%s", createRec.Code, createRec.Body.String())
	}

	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, path, nil))
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", listRec.Code, listRec.Body.String())
	}
	var branches []domain.ProjectBranch
	if err := json.Unmarshal(listRec.Body.Bytes(), &branches); err != nil {
		t.Fatalf("decode branches: %v", err)
	}
	if len(branches) != 2 || !branches[0].IsDefault || branches[1].Name != "release/2.1" {
		t.Fatalf("unexpected branches: %+v", branches)
	}
}

func TestBOMUploadFlagAutoCreatesProjectAndBranch(t *testing.T) {
	stores := service.Stores{
		Projects:      repository.NewMemProjectRepo(),
		Branches:      repository.NewMemProjectBranchRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Edges:         repository.NewMemComponentEdgeRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := service.New(stores, testScanner{}, testRules{})
	h := New(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"pkg","version":"1.0.0","purl":"pkg:npm/pkg@1.0.0"}]}`)
	payload, _ := json.Marshal(map[string]any{
		"projectName": "api-branch-project",
		"branch":      "feature/upload",
		"upload":      true,
		"bom":         base64.StdEncoding.EncodeToString(raw),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/bom", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Token      string `json:"token"`
		BranchUUID string `json:"branchUuid"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Token == "" || response.BranchUUID == "" {
		t.Fatalf("missing token or branch UUID: %+v", response)
	}

	project, err := svc.GetProject(context.Background(), "api-branch-project")
	if err != nil {
		t.Fatalf("project was not created: %v", err)
	}
	branch, err := svc.ResolveBranch(context.Background(), project.UUID, "feature/upload")
	if err != nil || branch.UUID != response.BranchUUID {
		t.Fatalf("branch was not created: branch=%+v err=%v", branch, err)
	}
	job, err := svc.GetJobStatus(context.Background(), response.Token)
	if err != nil || job.BranchUUID != branch.UUID {
		t.Fatalf("job is not branch-scoped: job=%+v err=%v", job, err)
	}
}

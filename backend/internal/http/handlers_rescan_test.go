package httphandler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
	"sca-go/internal/service"
)

type testScanner struct{}

func (testScanner) Scan(context.Context, string, string, string) (service.ScanResult, error) {
	return service.ScanResult{}, nil
}

type vulnScanner struct{}

func (vulnScanner) Scan(context.Context, string, string, string) (service.ScanResult, error) {
	return service.ScanResult{
		Vulnerabilities: []domain.Vulnerability{{
			ID:       "CVE-2099-0001",
			CVE:      "CVE-2099-0001",
			Severity: "CRITICAL",
		}},
	}, nil
}

type testRules struct{}

func (testRules) EvaluatePreScan(string, domain.RulesConfig) domain.GateResult {
	return domain.GateResult{Gate: "pass", FinalAction: "allow", Pipeline: "passed"}
}
func (testRules) EvaluatePostScan([]domain.Vulnerability, bool, bool, domain.RulesConfig, domain.GateResult) domain.GateResult {
	return domain.GateResult{Gate: "pass", FinalAction: "allow", Pipeline: "passed"}
}

func TestProjectRescanEndpointReturnsTokenJobAndBOM(t *testing.T) {
	stores := service.Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := service.New(stores, testScanner{}, testRules{})

	projectUUID := "proj-rescan"
	if err := stores.Projects.Create(context.Background(), domain.Project{
		UUID:      projectUUID,
		Name:      "rescan",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}

	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"a","version":"1.0.0","purl":"pkg:npm/a@1.0.0"}]}`)
	upload, err := svc.UploadBOM(context.Background(), projectUUID, raw)
	if err != nil {
		t.Fatalf("upload bom: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("process uploaded bom: %v", err)
	}

	h := New(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/project/"+projectUUID+"/rescan", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["token"] == "" {
		t.Fatalf("expected token in response, got %+v", resp)
	}
	if resp["token"] == upload.BOMUUID {
		t.Fatalf("token must contain job UUID, got bom UUID: %q", resp["token"])
	}
}

func TestBOMUploadAcceptsDependencyTrackJSONPayload(t *testing.T) {
	stores := service.Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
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
	reqBody := map[string]any{
		"projectName":    "dt-json-project",
		"projectVersion": "1.0.0",
		"autoCreate":     true,
		"bom":            base64.StdEncoding.EncodeToString(raw),
	}
	payload, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/bom", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["token"] == "" {
		t.Fatalf("expected token in response, got %+v", resp)
	}
}

func TestBOMUploadAcceptsPutMultipart(t *testing.T) {
	stores := service.Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := service.New(stores, testScanner{}, testRules{})

	projectUUID := "11111111-1111-1111-1111-111111111111"
	if err := stores.Projects.Create(context.Background(), domain.Project{
		UUID:      projectUUID,
		Name:      "put project",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}

	h := New(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"pkg","version":"1.0.0","purl":"pkg:npm/pkg@1.0.0"}]}`)
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	_ = w.WriteField("project", projectUUID)
	fw, _ := w.CreateFormFile("bom", "bom.json")
	_, _ = fw.Write(raw)
	_ = w.Close()

	req := httptest.NewRequest(http.MethodPut, "/api/v1/bom", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSingleItemEndpointsAndTokenAreBOMScoped(t *testing.T) {
	stores := service.Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := service.New(stores, vulnScanner{}, service.NewRulesEngineAdapter())

	projectUUID := "22222222-2222-2222-2222-222222222222"
	if err := stores.Projects.Create(context.Background(), domain.Project{
		UUID:      projectUUID,
		Name:      "single-item-project",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}

	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"pkg-a","version":"1.0.0","purl":"pkg:npm/pkg-a@1.0.0"}]}`)
	upload, err := svc.UploadBOM(context.Background(), projectUUID, raw)
	if err != nil {
		t.Fatalf("upload bom: %v", err)
	}
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("process job: %v", err)
	}

	comps, _ := stores.Components.ListByProject(context.Background(), projectUUID)
	findings, _ := stores.Findings.ListByBOM(context.Background(), upload.BOMUUID)
	if len(comps) == 0 || len(findings) == 0 {
		t.Fatalf("expected components and findings to exist")
	}

	h := New(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	recComp := httptest.NewRecorder()
	reqComp := httptest.NewRequest(http.MethodGet, "/api/v1/component/"+comps[0].UUID, nil)
	mux.ServeHTTP(recComp, reqComp)
	if recComp.Code != http.StatusOK {
		t.Fatalf("component by id expected 200, got %d body=%s", recComp.Code, recComp.Body.String())
	}

	recFind := httptest.NewRecorder()
	reqFind := httptest.NewRequest(http.MethodGet, "/api/v1/finding/"+findings[0].UUID, nil)
	mux.ServeHTTP(recFind, reqFind)
	if recFind.Code != http.StatusOK {
		t.Fatalf("finding by id expected 200, got %d body=%s", recFind.Code, recFind.Body.String())
	}

	recVuln := httptest.NewRecorder()
	reqVuln := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerability/CVE-2099-0001", nil)
	mux.ServeHTTP(recVuln, reqVuln)
	if recVuln.Code != http.StatusOK {
		t.Fatalf("vulnerability by id expected 200, got %d body=%s", recVuln.Code, recVuln.Body.String())
	}

	raw2 := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"pkg-b","version":"2.0.0","purl":"pkg:npm/pkg-b@2.0.0"}]}`)
	upload2, err := svc.UploadBOM(context.Background(), projectUUID, raw2)
	if err != nil {
		t.Fatalf("upload second bom: %v", err)
	}
	_ = upload2
	if _, err := svc.ProcessNextJob(context.Background()); err != nil {
		t.Fatalf("process second job: %v", err)
	}
	if err := stores.Findings.DeleteByBOM(context.Background(), upload2.BOMUUID); err != nil {
		t.Fatalf("delete second bom findings: %v", err)
	}

	recToken := httptest.NewRecorder()
	reqToken := httptest.NewRequest(http.MethodGet, "/api/v1/bom/token/"+upload.JobUUID, nil)
	mux.ServeHTTP(recToken, reqToken)
	if recToken.Code != http.StatusOK {
		t.Fatalf("token expected 200, got %d body=%s", recToken.Code, recToken.Body.String())
	}
	var tokenResp map[string]any
	if err := json.Unmarshal(recToken.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tokenResp["gate"] != "block" {
		t.Fatalf("expected first job token gate=block (job-scoped), got %+v", tokenResp)
	}
}

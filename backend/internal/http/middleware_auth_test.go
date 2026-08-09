package httphandler

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/repository"
	"sca-go/internal/service"
)

type authTestEnv struct {
	svc    *service.Service
	stores service.Stores
	issuer *auth.TokenIssuer
	mux    *http.ServeMux
}

func newAuthTestEnv(t *testing.T, legacyKey string) *authTestEnv {
	t.Helper()
	users, teams := repository.NewMemAuthStores()
	stores := service.Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
		ImageScans:    repository.NewMemImageScanRepo(),
		Users:         users,
		Teams:         teams,
		APIKeys:       repository.NewMemAPIKeyRepo(),
		ACL:           repository.NewMemACLRepo(),
		Secrets:       repository.NewMemSecretsRepo(),
	}
	svc := service.New(stores, testScanner{}, testRules{})

	logger := log.New(os.Stdout, "", 0)
	if err := auth.EnsureAdmin(context.Background(), stores.Users, stores.Teams, "", logger); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	issuer := auth.NewTokenIssuer([]byte("test-secret"), time.Hour)
	svc.SetAuth(issuer, nil, legacyKey)

	h := NewWithAuthenticator(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return &authTestEnv{svc: svc, stores: stores, issuer: issuer, mux: mux}
}

func (e *authTestEnv) do(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *authTestEnv) adminToken(t *testing.T) string {
	t.Helper()
	rec := e.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "admin",
	})
	if rec.Code != 200 {
		t.Fatalf("admin login: expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var res struct {
		Token               string `json:"token"`
		ForcePasswordChange bool   `json:"forcePasswordChange"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if !res.ForcePasswordChange {
		t.Fatal("bootstrap admin must carry forcePasswordChange")
	}
	rec = e.do(t, http.MethodPost, "/api/v1/auth/change-password", res.Token, map[string]string{
		"currentPassword": "admin", "newPassword": "brand-new-pass-1",
	})
	if rec.Code != 204 {
		t.Fatalf("change password: expected 204, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = e.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "brand-new-pass-1",
	})
	if rec.Code != 200 {
		t.Fatalf("relogin: expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var res2 struct {
		Token               string `json:"token"`
		ForcePasswordChange bool   `json:"forcePasswordChange"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res2)
	if res2.ForcePasswordChange {
		t.Fatal("force flag must clear after password change")
	}
	return res2.Token
}

func TestAuthNoCredentialsRejected(t *testing.T) {
	env := newAuthTestEnv(t, "")
	rec := env.do(t, http.MethodGet, "/api/v1/project", "", nil)
	if rec.Code != 401 {
		t.Fatalf("expected 401 without credentials, got %d", rec.Code)
	}
}

func TestAuthHealthAndMetricsOpen(t *testing.T) {
	env := newAuthTestEnv(t, "")
	for _, path := range []string{"/health", "/health/live"} {
		rec := env.do(t, http.MethodGet, path, "", nil)
		if rec.Code == 401 || rec.Code == 403 {
			t.Fatalf("%s must not require auth, got %d", path, rec.Code)
		}
	}
}

func TestMetricsRequiresSystemConfiguration(t *testing.T) {
	env := newAuthTestEnv(t, "")
	if rec := env.do(t, http.MethodGet, "/metrics", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("metrics without auth: got %d, want 401", rec.Code)
	}
	if rec := env.do(t, http.MethodGet, "/metrics", env.adminToken(t), nil); rec.Code != http.StatusOK {
		t.Fatalf("metrics with admin auth: got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthForcePasswordChangeBlocksAPI(t *testing.T) {
	env := newAuthTestEnv(t, "")
	rec := env.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "admin",
	})
	var res struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)

	rec = env.do(t, http.MethodGet, "/api/v1/project", res.Token, nil)
	if rec.Code != 403 {
		t.Fatalf("expected 403 while force_password_change, got %d", rec.Code)
	}
	rec = env.do(t, http.MethodGet, "/api/v1/auth/me", res.Token, nil)
	if rec.Code != 200 {
		t.Fatalf("/auth/me must be exempt, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthJWTHappyPathAndExpiry(t *testing.T) {
	env := newAuthTestEnv(t, "")
	token := env.adminToken(t)

	rec := env.do(t, http.MethodGet, "/api/v1/project", token, nil)
	if rec.Code != 200 {
		t.Fatalf("expected 200 with valid token, got %d body=%s", rec.Code, rec.Body.String())
	}

	expired := auth.NewTokenIssuer([]byte("test-secret"), -time.Minute)
	oldTok, _ := expired.Issue(1, "admin")
	rec = env.do(t, http.MethodGet, "/api/v1/project", oldTok, nil)
	if rec.Code != 401 {
		t.Fatalf("expected 401 with expired token, got %d", rec.Code)
	}
}

func TestAuthAPIKeyPermissions(t *testing.T) {
	env := newAuthTestEnv(t, "")
	admin := env.adminToken(t)

	rec := env.do(t, http.MethodPut, "/api/v1/admin/teams", admin, map[string]any{
		"name": "ci-readers", "permissions": []string{"VIEW_PORTFOLIO"},
	})
	if rec.Code != 201 {
		t.Fatalf("create team: expected 201, got %d body=%s", rec.Code, rec.Body.String())
	}
	var team struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &team)

	rec = env.do(t, http.MethodPut, "/api/v1/admin/api-keys", admin, map[string]any{
		"teamId": team.ID, "comment": "test",
	})
	if rec.Code != 201 {
		t.Fatalf("create key: expected 201, got %d body=%s", rec.Code, rec.Body.String())
	}
	var key struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &key)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/project", nil)
	req.Header.Set("X-Api-Key", key.Key)
	recKey := httptest.NewRecorder()
	env.mux.ServeHTTP(recKey, req)
	if recKey.Code != 200 {
		t.Fatalf("api key list projects: expected 200, got %d body=%s", recKey.Code, recKey.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/bom", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("X-Api-Key", key.Key)
	req.Header.Set("Content-Type", "application/json")
	recKey = httptest.NewRecorder()
	env.mux.ServeHTTP(recKey, req)
	if recKey.Code != 403 {
		t.Fatalf("api key without BOM_UPLOAD: expected 403, got %d body=%s", recKey.Code, recKey.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/project", nil)
	req.Header.Set("X-Api-Key", "wsca_definitelynotarealkey0000000000000000")
	recKey = httptest.NewRecorder()
	env.mux.ServeHTTP(recKey, req)
	if recKey.Code != 401 {
		t.Fatalf("invalid api key: expected 401, got %d", recKey.Code)
	}
}

func TestAuthLegacyGlobalKeyIsSuperuser(t *testing.T) {
	env := newAuthTestEnv(t, "old-global-key")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
	req.Header.Set("X-Api-Key", "old-global-key")
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("legacy key must act as superuser, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthDisabledHandlerAllowsEverything(t *testing.T) {
	users, teams := repository.NewMemAuthStores()
	stores := service.Stores{
		Projects: repository.NewMemProjectRepo(),
		BOMs:     repository.NewMemBOMRepo(),
		Findings: repository.NewMemFindingRepo(),
		Jobs:     repository.NewMemJobRepo(),
		Rules:    repository.NewMemRulesRepo(),
		Users:    users,
		Teams:    teams,
	}
	svc := service.New(stores, testScanner{}, testRules{})
	h := New(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/project", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("auth-disabled handler must allow, got %d body=%s", rec.Code, rec.Body.String())
	}
}

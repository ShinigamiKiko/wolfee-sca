package httphandler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCookieSessionRequiresCSRFForMutations(t *testing.T) {
	env := newAuthTestEnv(t, "")
	env.adminToken(t)

	login := env.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "brand-new-pass-1",
	})
	if login.Code != http.StatusOK {
		t.Fatalf("login: got %d body=%s", login.Code, login.Body.String())
	}
	var session, csrf *http.Cookie
	for _, cookie := range login.Result().Cookies() {
		switch cookie.Name {
		case sessionCookieName:
			session = cookie
		case csrfCookieName:
			csrf = cookie
		}
	}
	if session == nil || csrf == nil {
		t.Fatalf("login must set session and csrf cookies")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(session)
	req.AddCookie(csrf)
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing csrf header: got %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(session)
	req.AddCookie(csrf)
	req.Header.Set(csrfHeaderName, csrf.Value)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid csrf token: got %d body=%s", rec.Code, rec.Body.String())
	}
}

package httphandler

import (
	"net/http"
	"strings"

	"sca-go/internal/auth"
)

func (h *Handler) authenticate(r *http.Request) (*auth.Principal, error) {
	if h.svc == nil || !h.authEnabled {
		return &auth.Principal{Username: "anonymous", Superuser: true}, nil
	}

	cred := r.Header.Get("X-Api-Key")
	if cred == "" {
		if v := r.Header.Get("Authorization"); strings.HasPrefix(v, "Bearer ") {
			cred = strings.TrimPrefix(v, "Bearer ")
		}
	}
	if cred == "" {
		if cookie, err := r.Cookie(sessionCookieName); err == nil {
			cred = cookie.Value
		}
	}
	if cred == "" {
		return nil, errUnauthorized
	}

	if legacy := h.svc.LegacyAPIKey(); legacy != "" && cred == legacy {
		return &auth.Principal{Username: "legacy-api-key", IsAPIKey: true, Superuser: true}, nil
	}

	if auth.IsAPIKeyFormat(cred) {
		return h.svc.PrincipalForAPIKey(r.Context(), cred)
	}

	userID, _, err := h.svc.VerifyToken(cred)
	if err != nil {
		return nil, errUnauthorized
	}
	return h.svc.PrincipalForUser(r.Context(), userID)
}

var errUnauthorized = authError{}

type authError struct{}

func (authError) Error() string { return "Unauthorized" }

func isPasswordChangeExempt(path string) bool {
	return path == "/api/v1/auth/change-password" || path == "/api/v1/auth/me"
}

func (h *Handler) auth(required auth.Permission, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := h.authenticate(r)
		if err != nil {
			writeError(w, r, 401, "Unauthorized")
			return
		}
		if p.ForcePasswordChange && !isPasswordChangeExempt(r.URL.Path) {
			writeError(w, r, 403, "password change required")
			return
		}
		if p.UserID != 0 && !p.IsAPIKey && cookieAuthentication(r) && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !validCSRF(r) {
			writeError(w, r, 403, "CSRF token required")
			return
		}
		if required != "" && !p.Has(required) {
			writeError(w, r, 403, "permission "+string(required)+" required")
			return
		}
		next(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	}
}

func cookieAuthentication(r *http.Request) bool {
	if r.Header.Get("X-Api-Key") != "" || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return false
	}
	_, err := r.Cookie(sessionCookieName)
	return err == nil
}

func (h *Handler) WrapAuth(perm auth.Permission, next http.HandlerFunc) http.HandlerFunc {
	return h.auth(perm, next)
}

func (h *Handler) require(w http.ResponseWriter, r *http.Request, perm auth.Permission) bool {
	p := auth.PrincipalFrom(r.Context())
	if p == nil || p.Has(perm) {
		return true
	}
	writeError(w, r, 403, "permission "+string(perm)+" required")
	return false
}

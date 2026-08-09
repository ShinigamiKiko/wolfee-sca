package httphandler

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"os"
	"strconv"
	"strings"
)

const (
	sessionCookieName = "wolfee.session"
	csrfCookieName    = "wolfee.csrf"
	csrfHeaderName    = "X-CSRF-Token"
)

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, remember bool) {
	maxAge := 0
	if remember {
		maxAge = 30 * 24 * 60 * 60
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: token, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: secureCookies(r), SameSite: http.SameSiteLaxMode})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookies(r), SameSite: http.SameSiteLaxMode})
}

func setCSRFCookie(w http.ResponseWriter, r *http.Request) {
	if existing, err := r.Cookie(csrfCookieName); err == nil && existing.Value != "" {
		return
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: base64.RawURLEncoding.EncodeToString(buf), Path: "/", Secure: secureCookies(r), SameSite: http.SameSiteLaxMode})
}

func clearCSRFCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: "", Path: "/", MaxAge: -1, Secure: secureCookies(r), SameSite: http.SameSiteLaxMode})
}

func validCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	return err == nil && cookie.Value != "" && cookie.Value == r.Header.Get(csrfHeaderName)
}

func secureCookies(r *http.Request) bool {
	if value := strings.TrimSpace(os.Getenv("WOLFEE_COOKIE_SECURE")); value != "" {
		parsed, err := strconv.ParseBool(value)
		if err == nil {
			return parsed
		}
	}
	return r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

package httphandler

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(p)
	s.bytes += n
	return n, err
}

func LoggingMiddleware(logger *log.Logger, next http.Handler) http.Handler {
	format := strings.ToLower(strings.TrimSpace(os.Getenv("LOG_FORMAT")))
	if format == "" {
		format = "text"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/health") {
			next.ServeHTTP(w, r)
			return
		}

		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		dur := time.Since(start)

		recordHTTP(r.Method, routeLabel(r.URL.Path), rec.status, dur)

		if format == "json" {
			payload := map[string]any{
				"ts":          start.UTC().Format(time.RFC3339Nano),
				"level":       statusLevel(rec.status),
				"method":      r.Method,
				"path":        r.URL.Path,
				"status":      rec.status,
				"bytes":       rec.bytes,
				"duration_ms": dur.Milliseconds(),
				"remote":      r.RemoteAddr,
			}
			if b, err := json.Marshal(payload); err == nil {
				logger.Println(string(b))
			}
			return
		}
		logger.Printf("[http] %s %s → %d (%d bytes, %s)",
			r.Method, r.URL.Path, rec.status, rec.bytes, dur.Round(time.Millisecond))
	})
}

func statusLevel(code int) string {
	switch {
	case code >= 500:
		return "error"
	case code >= 400:
		return "warn"
	default:
		return "info"
	}
}

func routeLabel(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if looksLikeID(p) {
			parts[i] = ":id"
		}
	}
	out := strings.Join(parts, "/")
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

func looksLikeID(s string) bool {
	if len(s) >= 32 {
		return true
	}
	digits := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits > 0 && digits == len(s)
}

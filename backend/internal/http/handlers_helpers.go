package httphandler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sca-go/internal/service"
)

const maxJSONBodyBytes = 1 << 20

func limitJSONBody(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	path := ""
	if r != nil && r.URL != nil {
		path = r.URL.Path
	}
	writeJSON(w, status, map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"status":    status,
		"error":     http.StatusText(status),
		"message":   msg,
		"path":      path,
	})
}

func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	var appErr service.AppError
	if errors.As(err, &appErr) {
		writeError(w, r, appErr.Code, appErr.Message)
		return
	}
	writeError(w, r, 500, err.Error())
}

func parsePagination(r *http.Request) (page, size int) {
	page, _ = strconv.Atoi(r.URL.Query().Get("page"))
	size, _ = strconv.Atoi(r.URL.Query().Get("size"))
	if size == 0 {
		size, _ = strconv.Atoi(r.URL.Query().Get("pageSize"))
	}
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 100
	}
	if size > 10000 {
		size = 10000
	}
	return
}

func paginate[T any](items []T, page, size int) []T {
	total := len(items)
	start := (page - 1) * size
	if start >= total {
		return []T{}
	}
	end := start + size
	if end > total {
		end = total
	}
	return items[start:end]
}

func resolveProjectID(h *Handler, r *http.Request, id string) string {
	if looksLikeUUID(id) {
		return id
	}
	p, err := h.svc.GetProject(r.Context(), id)
	if err != nil {
		return id
	}
	return p.UUID
}

func requestedBranch(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return strings.TrimSpace(r.URL.Query().Get("branch"))
}

func sanitizeFilename(name string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' {
			return r
		}
		return -1
	}, name)
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

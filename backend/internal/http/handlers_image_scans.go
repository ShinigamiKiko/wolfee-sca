package httphandler

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
)

const (
	defaultImageScanMaxBytes = 50 << 20
	defaultImageScanMaxVulns = 50_000
)

func envInt64(name string, def int64) int64 {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func parseImageScanTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

type imageScanUploadDTO struct {
	Image           string             `json:"image"`
	Scanner         string             `json:"scanner"`
	ScannedAt       *string            `json:"scannedAt,omitempty"`
	Vulnerabilities []domain.ImageVuln `json:"vulnerabilities"`
}

func (h *Handler) handleImageScansByProject(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/image-scan/project/")
	projectID = strings.TrimSuffix(projectID, "/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)

	switch r.Method {
	case http.MethodGet:
		scans, err := h.svc.ListImageScansForBranch(r.Context(), projectID, requestedBranch(r))
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		if scans == nil {
			scans = []domain.ImageScan{}
		}
		total := len(scans)
		w.Header().Set("X-Total-Count", strconv.Itoa(total))
		q := r.URL.Query()
		hasPaging := q.Has("limit") || q.Has("offset")
		if hasPaging {
			limit := atoiDefault(q.Get("limit"), 100)
			offset := atoiDefault(q.Get("offset"), 0)
			if limit < 1 {
				limit = 1
			}
			if limit > 1000 {
				limit = 1000
			}
			if offset < 0 {
				offset = 0
			}
			if offset > total {
				offset = total
			}
			end := offset + limit
			if end > total {
				end = total
			}
			scans = scans[offset:end]
		}
		writeJSON(w, 200, scans)

	case http.MethodPost:
		if !h.require(w, r, auth.BOMUpload) {
			return
		}
		maxBytes := envInt64("WOLFEE_IMAGE_SCAN_MAX_BYTES", defaultImageScanMaxBytes)
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)

		var dto imageScanUploadDTO
		if err := json.NewDecoder(r.Body).Decode(&dto); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeError(w, r, 413, "image scan body exceeds limit ("+strconv.FormatInt(maxBytes, 10)+" bytes)")
				return
			}
			writeError(w, r, 400, "invalid JSON body: "+err.Error())
			return
		}

		maxVulns := envInt64("WOLFEE_IMAGE_SCAN_MAX_VULNS", defaultImageScanMaxVulns)
		if int64(len(dto.Vulnerabilities)) > maxVulns {
			writeError(w, r, 413, "image scan has too many vulnerabilities (limit="+strconv.FormatInt(maxVulns, 10)+")")
			return
		}

		scan := domain.ImageScan{
			ProjectUUID:     projectID,
			BranchUUID:      requestedBranch(r),
			Image:           strings.TrimSpace(dto.Image),
			Scanner:         strings.TrimSpace(dto.Scanner),
			Vulnerabilities: dto.Vulnerabilities,
		}
		if dto.ScannedAt != nil && *dto.ScannedAt != "" {
			if t, ok := parseImageScanTime(*dto.ScannedAt); ok {
				scan.ScannedAt = &t
			}
		}
		saved, err := h.svc.SaveImageScan(r.Context(), scan)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		RecordImageScanUploaded(len(saved.Vulnerabilities))
		writeJSON(w, 201, saved)

	default:
		writeError(w, r, 405, "GET or POST required")
	}
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func (h *Handler) handleImageScanByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/image-scan/")
	if strings.HasPrefix(rest, "project/") {
		h.handleImageScansByProject(w, r)
		return
	}
	id := strings.TrimSuffix(rest, "/")
	if id == "" {
		writeError(w, r, 400, "scan uuid required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		scan, err := h.svc.GetImageScan(r.Context(), id)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, scan)

	case http.MethodDelete:
		if !h.require(w, r, auth.PortfolioManagement) {
			return
		}
		if err := h.svc.DeleteImageScan(r.Context(), id); err != nil {
			writeServiceError(w, r, err)
			return
		}
		w.WriteHeader(204)

	default:
		writeError(w, r, 405, "GET or DELETE required")
	}
}

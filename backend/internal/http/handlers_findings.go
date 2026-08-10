package httphandler

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
	"sca-go/internal/service"
)

func (h *Handler) handleFindingsByProject(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/finding/project/")
	parts := strings.SplitN(rest, "/", 2)
	projectID := parts[0]
	subpath := ""
	if len(parts) > 1 {
		subpath = parts[1]
	}

	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)

	// VEX import: POST /api/v1/finding/project/{id}/import (CycloneDX VEX body).
	if r.Method == http.MethodPost && subpath == "import" {
		if !h.require(w, r, auth.VulnerabilityAnalysis) {
			return
		}
		findings, err := h.svc.GetFindingsForBranch(r.Context(), projectID, requestedBranch(r))
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		h.importCycloneDXVEX(w, r, projectID, findings)
		return
	}

	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET or POST required")
		return
	}

	findings, err := h.svc.GetFindingsForBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	if subpath == "export" {
		format := r.URL.Query().Get("format")
		if format == "sarif" || format == "vex" || format == "cyclonedx-vex" {
			// An export describes the delivered artifact, which includes its
			// container images — leaving them out understated the risk of
			// anything shipped as an image. ?images=false opts out.
			if r.URL.Query().Get("images") != "false" {
				imageFindings, err := h.svc.GetImageFindingsForBranch(r.Context(), projectID, requestedBranch(r))
				if err == nil {
					findings = append(findings, imageFindings...)
				} else {
					log.Printf("[api][export] image findings unavailable project=%s err=%v", projectID, err)
				}
			}
		}
		switch format {
		case "sarif":
			writeSARIF(w, projectID, findings)
			return
		case "vex", "cyclonedx-vex":
			writeCycloneDXVEX(w, projectID, findings)
			return
		}
	}

	total := len(findings)
	page, size := parsePagination(r)
	findings = paginate(findings, page, size)

	dtos := make([]dtFinding, len(findings))
	for i, f := range findings {
		dtos[i] = findingToDTO(f)
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	writeJSON(w, 200, dtos)
}

func (h *Handler) handleFindingsByBOM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}

	bomID := strings.TrimPrefix(r.URL.Path, "/api/v1/finding/bom/")
	bomID = strings.TrimSuffix(bomID, "/")
	if bomID == "" {
		writeError(w, r, 400, "bom uuid required")
		return
	}

	findings, err := h.svc.GetFindingsByBOM(r.Context(), bomID)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	total := len(findings)
	page, size := parsePagination(r)
	findings = paginate(findings, page, size)
	log.Printf("[api][finding][bom] bom=%s total=%d page=%d size=%d returned=%d",
		bomID, total, page, size, len(findings))

	dtos := make([]dtFinding, len(findings))
	for i, f := range findings {
		dtos[i] = findingToDTO(f)
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	writeJSON(w, 200, dtos)
}

func (h *Handler) handleFindingByID(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if strings.HasPrefix(path, "/api/v1/finding/") &&
		!strings.HasSuffix(path, "/analysis") &&
		!strings.HasSuffix(path, "/audit") &&
		r.Method == http.MethodGet {
		findingUUID := strings.TrimPrefix(path, "/api/v1/finding/")
		f, err := h.svc.GetFindingByUUID(r.Context(), findingUUID)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, findingToDTO(f))
		return
	}

	if strings.HasSuffix(path, "/analysis") && r.Method == http.MethodPut {
		if !h.require(w, r, auth.VulnerabilityAnalysis) {
			return
		}
		findingUUID := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/finding/"), "/analysis")
		projectID := r.URL.Query().Get("project")
		if projectID == "" {
			writeError(w, r, 400, "project query param required")
			return
		}
		var req service.UpdateAnalysisRequest
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, r, 400, "invalid request body")
			return
		}
		if err := h.svc.UpdateFindingAnalysis(r.Context(), projectID, findingUUID, req); err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
		return
	}

	if strings.HasSuffix(path, "/audit") && r.Method == http.MethodGet {
		findingUUID := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/finding/"), "/audit")
		audit, err := h.svc.GetFindingAudit(r.Context(), findingUUID)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		if audit == nil {
			audit = []domain.AnalysisAudit{}
		}
		writeJSON(w, 200, audit)
		return
	}

	writeError(w, r, 404, "not found")
}

func (h *Handler) handleTriage(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/triage/")
	parts := strings.SplitN(rest, "/", 2)
	projectID := resolveProjectID(h, r, parts[0])
	vulnID := ""
	if len(parts) == 2 {
		vulnID = parts[1]
	}

	switch r.Method {
	case http.MethodGet:
		entries, err := h.svc.ListTriage(r.Context(), projectID)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, entries)

	case http.MethodPost:
		if !h.require(w, r, auth.VulnerabilityAnalysis) {
			return
		}
		var req service.TriageRequest
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		if strings.TrimSpace(req.VulnID) == "" {
			writeError(w, r, 400, "vulnId is required")
			return
		}
		if err := h.svc.AddTriage(r.Context(), projectID, req); err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})

	case http.MethodDelete:
		if !h.require(w, r, auth.VulnerabilityAnalysis) {
			return
		}
		if vulnID == "" {
			writeError(w, r, 400, "vulnId required in path")
			return
		}
		pkg := r.URL.Query().Get("pkg")
		ver := r.URL.Query().Get("ver")
		if err := h.svc.RemoveTriage(r.Context(), projectID, vulnID, pkg, ver); err != nil {
			writeServiceError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeError(w, r, 405, "GET, POST or DELETE required")
	}
}

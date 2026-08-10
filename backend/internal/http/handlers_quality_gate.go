package httphandler

import (
	"net/http"
	"strings"
)

// handlePortfolioQualityGate answers for every visible project at once, so the
// portfolio view does not issue one request per project.
func (h *Handler) handlePortfolioQualityGate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, "GET required")
		return
	}
	report, err := h.svc.GetPortfolioQualityGate(r.Context())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (h *Handler) handleBranchQualityGate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, "GET required")
		return
	}
	projectID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/quality-gate/project/"), "/")
	if projectID == "" || strings.Contains(projectID, "/") {
		writeError(w, r, http.StatusBadRequest, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)
	gate, err := h.svc.GetBranchQualityGate(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, gate)
}

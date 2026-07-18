package httphandler

import (
	"log"
	"net/http"
	"strings"
)

func (h *Handler) handleScanHistoryByProject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/scan/project/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)

	history, err := h.svc.GetScanHistoryByBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		log.Printf("[api][scan] history failed project=%s err=%v", projectID, err)
		writeServiceError(w, r, err)
		return
	}
	log.Printf("[api][scan] history project=%s jobs=%d", projectID, len(history))
	writeJSON(w, 200, history)
}

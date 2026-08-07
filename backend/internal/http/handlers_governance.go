package httphandler

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sca-go/internal/auth"
	"sca-go/internal/domain"
	"strings"
)

func (h *Handler) handleProjectGovernance(w http.ResponseWriter, r *http.Request) {
	projectUUID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/project-governance/"), "/")
	if projectUUID == "" || strings.Contains(projectUUID, "/") {
		writeError(w, r, 400, "invalid project uuid")
		return
	}
	switch r.Method {
	case http.MethodGet:
		out, err := h.svc.GetProjectGovernance(r.Context(), projectUUID)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, out)
	case http.MethodPut:
		if !h.require(w, r, auth.AccessManagement) {
			return
		}
		var in struct {
			BranchRetentionDays *int                      `json:"branchRetentionDays"`
			RescanIntervalHours *int                      `json:"rescanIntervalHours"`
			Grants              []domain.ProjectTeamGrant `json:"grants"`
		}
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		out, err := h.svc.UpdateProjectGovernance(r.Context(), projectUUID, in.BranchRetentionDays, in.RescanIntervalHours, in.Grants)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, out)
	default:
		writeError(w, r, 405, "GET or PUT required")
	}
}

func (h *Handler) handleProjectBranchDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, r, 405, "DELETE required")
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/project-branch/"), "/")
	parts := strings.SplitN(tail, "/", 2)
	if len(parts) != 2 {
		writeError(w, r, 400, "project and branch are required")
		return
	}
	if !h.require(w, r, auth.PortfolioManagement) {
		return
	}
	branch, err := url.PathUnescape(parts[1])
	if err != nil {
		writeError(w, r, 400, "invalid branch")
		return
	}
	if err := h.svc.DeleteBranch(r.Context(), parts[0], branch); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

package httphandler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"sca-go/internal/auth"
	"sca-go/internal/service"
)

func (h *Handler) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	limitJSONBody(w, r)
	switch r.Method {
	case http.MethodGet:
		users, err := h.svc.AdminListUsers(r.Context())
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, users)
	case http.MethodPut:
		var in service.CreateUserInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		u, err := h.svc.AdminCreateUser(r.Context(), in)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 201, u)
	default:
		writeError(w, r, 405, "method not allowed")
	}
}

func (h *Handler) handleAdminUserByID(w http.ResponseWriter, r *http.Request) {
	limitJSONBody(w, r)
	id, ok := trailingID(w, r, "/api/v1/admin/users/")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodPost:
		var in service.UpdateUserInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		u, err := h.svc.AdminUpdateUser(r.Context(), id, in)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, u)
	case http.MethodDelete:
		if err := h.svc.AdminDeleteUser(r.Context(), id); err != nil {
			writeServiceError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, r, 405, "method not allowed")
	}
}

func (h *Handler) handleAdminTeams(w http.ResponseWriter, r *http.Request) {
	limitJSONBody(w, r)
	switch r.Method {
	case http.MethodGet:
		teams, err := h.svc.AdminListTeams(r.Context())
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, teams)
	case http.MethodPut:
		var in struct {
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		t, err := h.svc.AdminCreateTeam(r.Context(), in.Name, in.Permissions)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 201, t)
	default:
		writeError(w, r, 405, "method not allowed")
	}
}

func (h *Handler) handleAdminTeamByID(w http.ResponseWriter, r *http.Request) {
	limitJSONBody(w, r)
	id, ok := trailingID(w, r, "/api/v1/admin/teams/")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodPost:
		var in service.UpdateTeamInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		if err := h.svc.AdminUpdateTeam(r.Context(), id, in); err != nil {
			writeServiceError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		if err := h.svc.AdminDeleteTeam(r.Context(), id); err != nil {
			writeServiceError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, r, 405, "method not allowed")
	}
}

func (h *Handler) handleAdminAPIKeys(w http.ResponseWriter, r *http.Request) {
	limitJSONBody(w, r)
	switch r.Method {
	case http.MethodGet:
		keys, err := h.svc.AdminListAPIKeys(r.Context())
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, keys)
	case http.MethodPut:
		var in struct {
			TeamID  int64  `json:"teamId"`
			Comment string `json:"comment"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		k, err := h.svc.AdminCreateAPIKey(r.Context(), in.TeamID, in.Comment)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 201, k)
	default:
		writeError(w, r, 405, "method not allowed")
	}
}

func (h *Handler) handleAdminAPIKeyByID(w http.ResponseWriter, r *http.Request) {
	id, ok := trailingID(w, r, "/api/v1/admin/api-keys/")
	if !ok {
		return
	}
	if r.Method != http.MethodDelete {
		writeError(w, r, 405, "method not allowed")
		return
	}
	if err := h.svc.AdminDeleteAPIKey(r.Context(), id); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleAdminPermissions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "method not allowed")
		return
	}
	type permDTO struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	desc := map[auth.Permission]string{
		auth.ViewPortfolio:         "Read projects, BOMs, components, metrics",
		auth.PortfolioManagement:   "Create/update/delete projects and BOMs",
		auth.BOMUpload:             "Upload SBOMs and image scans, trigger rescans",
		auth.ViewVulnerability:     "Read findings and vulnerabilities",
		auth.VulnerabilityAnalysis: "Triage findings, set analysis state",
		auth.PolicyManagement:      "Edit global and per-project rules",
		auth.AccessManagement:      "Manage users, teams, API keys, ACLs",
		auth.SystemConfiguration:   "Manage system-level configuration",
	}
	out := make([]permDTO, 0, len(desc))
	for _, p := range auth.AllPermissions() {
		out = append(out, permDTO{Name: string(p), Description: desc[p]})
	}
	writeJSON(w, 200, out)
}

func (h *Handler) handleAdminACL(w http.ResponseWriter, r *http.Request) {
	limitJSONBody(w, r)
	if r.Method != http.MethodPut {
		writeError(w, r, 405, "method not allowed")
		return
	}
	var in struct {
		ProjectUUID string  `json:"projectUuid"`
		TeamIDs     []int64 `json:"teamIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, r, 400, "invalid JSON body")
		return
	}
	if in.ProjectUUID == "" {
		writeError(w, r, 400, "projectUuid is required")
		return
	}
	if err := h.svc.AdminSetProjectACL(r.Context(), in.ProjectUUID, in.TeamIDs); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleAdminACLByProject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "method not allowed")
		return
	}
	uuid := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/acl/project/")
	if uuid == "" || strings.Contains(uuid, "/") {
		writeError(w, r, 400, "invalid project uuid")
		return
	}
	ids, err := h.svc.AdminGetProjectACL(r.Context(), uuid)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"teamIds": ids})
}

func trailingID(w http.ResponseWriter, r *http.Request, prefix string) (int64, bool) {
	raw := strings.TrimPrefix(r.URL.Path, prefix)
	raw = strings.TrimSuffix(raw, "/")
	if raw == "" || strings.Contains(raw, "/") {
		writeError(w, r, 400, "invalid id in path")
		return 0, false
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		writeError(w, r, 400, "invalid id in path")
		return 0, false
	}
	return id, true
}

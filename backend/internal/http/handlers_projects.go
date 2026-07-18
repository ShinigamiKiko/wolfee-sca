package httphandler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
)

func (h *Handler) handleProjects(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		projects, err := h.svc.ListProjects(r.Context())
		if err != nil {
			writeError(w, r, 500, err.Error())
			return
		}

		nameFilter := strings.ToLower(r.URL.Query().Get("name"))
		tagFilter := strings.ToLower(r.URL.Query().Get("tag"))
		var filtered []domain.Project
		for _, p := range projects {
			if nameFilter != "" && !strings.Contains(strings.ToLower(p.Name), nameFilter) {
				continue
			}
			if tagFilter != "" {
				hasTag := false
				for _, t := range p.Tags {
					if strings.ToLower(t) == tagFilter {
						hasTag = true
						break
					}
				}
				if !hasTag {
					continue
				}
			}
			filtered = append(filtered, p)
		}

		total := len(filtered)
		page, size := parsePagination(r)
		start := (page - 1) * size
		end := start + size
		if start >= total {
			filtered = []domain.Project{}
		} else {
			if end > total {
				end = total
			}
			filtered = filtered[start:end]
		}

		dtos := make([]dtProject, len(filtered))
		for i, p := range filtered {
			dtos[i] = projectToDTO(p)
		}

		w.Header().Set("X-Total-Count", strconv.Itoa(total))
		writeJSON(w, 200, dtos)

	case http.MethodPut:
		if !h.require(w, r, auth.PortfolioManagement) {
			return
		}
		var body struct {
			Name        string    `json:"name"`
			Version     string    `json:"version"`
			Classifier  string    `json:"classifier"`
			Description string    `json:"description"`
			Tags        []dtTag   `json:"tags"`
			Active      *bool     `json:"active"`
			Parent      *dtParent `json:"parent"`
		}
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}

		tags := make([]string, len(body.Tags))
		for i, t := range body.Tags {
			tags[i] = t.Name
		}
		p := domain.Project{
			Name:        body.Name,
			Version:     body.Version,
			Classifier:  body.Classifier,
			Description: body.Description,
			Tags:        tags,
		}
		if body.Active != nil {
			p.Active = *body.Active
		}
		if body.Parent != nil {
			p.ParentUUID = body.Parent.UUID
		}

		created, err := h.svc.CreateProject(r.Context(), p)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 201, projectToDTO(created))

	default:
		writeError(w, r, 405, "GET or PUT required")
	}
}

func (h *Handler) handleProjectByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/project/")
	if id == "" || id == "lookup" {
		if id == "lookup" {
			h.handleProjectLookup(w, r)
			return
		}
		writeError(w, r, 400, "project uuid or slug required")
		return
	}
	if strings.HasSuffix(id, "/branches") {
		h.handleProjectBranches(w, r, strings.TrimSuffix(id, "/branches"))
		return
	}
	if strings.HasSuffix(id, "/rescan") {
		if r.Method != http.MethodPost {
			writeError(w, r, 405, "POST required")
			return
		}
		if !h.require(w, r, auth.BOMUpload) {
			return
		}
		projectID := strings.TrimSuffix(id, "/rescan")
		projectID = strings.TrimSuffix(projectID, "/")
		projectID = resolveProjectID(h, r, projectID)
		result, err := h.svc.RescanActiveBOMForBranch(r.Context(), projectID, requestedBranch(r))
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, dtBomResponse{Token: result.JobUUID, BranchUUID: result.BranchUUID})
		return
	}

	switch r.Method {
	case http.MethodGet:
		if !h.require(w, r, auth.ViewPortfolio) {
			return
		}
		p, err := h.svc.GetProject(r.Context(), id)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, projectToDTO(p))

	case http.MethodPost:
		if !h.require(w, r, auth.PortfolioManagement) {
			return
		}
		var body struct {
			Name        string  `json:"name"`
			Version     string  `json:"version"`
			Description string  `json:"description"`
			Active      *bool   `json:"active"`
			Tags        []dtTag `json:"tags"`
		}
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		p, err := h.svc.GetProject(r.Context(), id)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		if body.Name != "" {
			p.Name = body.Name
		}
		if body.Version != "" {
			p.Version = body.Version
		}
		if body.Description != "" {
			p.Description = body.Description
		}
		if body.Active != nil {
			p.Active = *body.Active
		}
		if len(body.Tags) > 0 {
			p.Tags = make([]string, len(body.Tags))
			for i, t := range body.Tags {
				p.Tags[i] = t.Name
			}
		}
		updated, err := h.svc.UpdateProject(r.Context(), p)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, projectToDTO(updated))

	case http.MethodDelete:
		if !h.require(w, r, auth.PortfolioManagement) {
			return
		}
		if err := h.svc.DeleteProject(r.Context(), id); err != nil {
			writeServiceError(w, r, err)
			return
		}
		w.WriteHeader(204)

	default:
		writeError(w, r, 405, "GET, POST, or DELETE required")
	}
}

func (h *Handler) handleProjectBranches(w http.ResponseWriter, r *http.Request, projectID string) {
	projectID = resolveProjectID(h, r, strings.TrimSuffix(projectID, "/"))
	if projectID == "" {
		writeError(w, r, 400, "project uuid or slug required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if !h.require(w, r, auth.ViewPortfolio) {
			return
		}
		branches, err := h.svc.ListBranches(r.Context(), projectID)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, branches)
	case http.MethodPost:
		if !h.require(w, r, auth.BOMUpload) {
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		branch, err := h.svc.CreateBranch(r.Context(), projectID, body.Name)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 201, branch)
	default:
		writeError(w, r, 405, "GET or POST required")
	}
}

func (h *Handler) handleProjectLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, r, 405, "POST required")
		return
	}
	var req struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	limitJSONBody(w, r)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, r, 400, `"name" is required`)
		return
	}
	project, created, err := h.svc.GetOrCreateBySlug(r.Context(), req.Name, req.Version)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, projectToDTO(project))
}

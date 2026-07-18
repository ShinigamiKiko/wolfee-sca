package httphandler

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
	"sca-go/internal/modules"
)

func (h *Handler) handleComponentsByProject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/component/project/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)

	components, err := h.svc.GetComponentsForBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	total := len(components)
	page, size := parsePagination(r)
	components = paginate(components, page, size)

	dtos := make([]dtComponent, len(components))
	for i, c := range components {
		dtos[i] = componentToDTO(r.Context(), c)
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	writeJSON(w, 200, dtos)
}

func (h *Handler) handleComponentsByBOM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	bomID := strings.TrimPrefix(r.URL.Path, "/api/v1/component/bom/")
	bomID = strings.TrimSuffix(bomID, "/")
	if bomID == "" {
		writeError(w, r, 400, "bom uuid required")
		return
	}

	components, err := h.svc.GetComponentsByBOM(r.Context(), bomID)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	total := len(components)
	page, size := parsePagination(r)
	components = paginate(components, page, size)
	log.Printf("[api][component][bom] bom=%s total=%d page=%d size=%d returned=%d",
		bomID, total, page, size, len(components))

	dtos := make([]dtComponent, len(components))
	for i, c := range components {
		dtos[i] = componentToDTO(r.Context(), c)
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	writeJSON(w, 200, dtos)
}

func (h *Handler) handleComponentByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/component/")
	if strings.HasPrefix(rest, "project/") {
		h.handleComponentsByProject(w, r)
		return
	}
	if strings.HasPrefix(rest, "edges/") {
		h.handleComponentEdges(w, r)
		return
	}
	component, err := h.svc.GetComponentByUUID(r.Context(), rest)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, 200, componentToDTO(r.Context(), component))
}

func (h *Handler) handleProjectMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/metrics/project/")
	parts := strings.SplitN(rest, "/", 2)
	projectID := parts[0]
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)

	findings, err := h.svc.GetFindingsForBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	components, err := h.svc.GetComponentsForBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	m := dtMetrics{
		Components:    len(components),
		FindingsTotal: len(findings),
	}
	if len(findings) > 0 {
		first := findings[0].FoundAt
		last := findings[0].FoundAt
		for _, f := range findings[1:] {
			if f.FoundAt.Before(first) {
				first = f.FoundAt
			}
			if f.FoundAt.After(last) {
				last = f.FoundAt
			}
		}
		m.FirstOccurrence = first
		m.LastOccurrence = last
	}
	vulnComps := map[string]bool{}
	for _, f := range findings {
		vulnComps[f.ComponentUUID] = true
		switch strings.ToUpper(f.Vulnerability.Severity) {
		case "CRITICAL":
			m.Critical++
		case "HIGH":
			m.High++
		case "MEDIUM":
			m.Medium++
		case "LOW":
			m.Low++
		default:
			m.Unassigned++
		}
		if !f.Suppressed {
			m.Vulnerabilities++
		}
		if f.AnalysisState != "NOT_SET" || f.Suppressed {
			m.FindingsAudited++
		} else {
			m.FindingsUnaudited++
		}
	}
	m.VulnerableComponents = len(vulnComps)
	writeJSON(w, 200, m)
}

func (h *Handler) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, err := h.svc.GetRules(r.Context())
		if err != nil {
			writeError(w, r, 500, err.Error())
			return
		}
		writeJSON(w, 200, cfg)
	case http.MethodPut:
		if !h.require(w, r, auth.PolicyManagement) {
			return
		}
		var cfg domain.RulesConfig
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeError(w, r, 400, "invalid JSON")
			return
		}
		if err := h.svc.SaveRules(r.Context(), cfg); err != nil {
			writeError(w, r, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeError(w, r, 405, "GET or PUT required")
	}
}

func (h *Handler) handleProjectRules(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/project-rules/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)

	switch r.Method {
	case http.MethodGet:
		cfg, err := h.svc.GetProjectRules(r.Context(), projectID)
		if err != nil {
			cfg, err = h.svc.GetRules(r.Context())
			if err != nil {
				writeServiceError(w, r, err)
				return
			}
		}
		writeJSON(w, 200, cfg)

	case http.MethodPut:
		if !h.require(w, r, auth.PolicyManagement) {
			return
		}
		var cfg domain.RulesConfig
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeError(w, r, 400, "invalid rules config")
			return
		}
		if err := h.svc.SaveProjectRules(r.Context(), projectID, cfg); err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, 200, cfg)

	default:
		writeError(w, r, 405, "GET or PUT required")
	}
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := "UP"
	dbStatus := "UP"
	if err := h.svc.Ping(r.Context()); err != nil {
		status = "DEGRADED"
		dbStatus = "DOWN: " + err.Error()
	}

	osvKeys := len(modules.OSVIndexKeys())
	external := os.Getenv("WOLFEE_DEPS_EXTERNAL") == "true"
	scannerMsg := "warming"
	if external {
		scannerMsg = "external"
	} else if osvKeys > 0 {
		scannerMsg = "ready"
	}

	code := 200
	if dbStatus != "UP" {
		code = 503
	}
	writeJSON(w, code, map[string]any{
		"status":   status,
		"database": dbStatus,
		"scanner": map[string]any{
			"status":         scannerMsg,
			"osvIndexKeys":   osvKeys,
			"externalDepsOn": external,
		},
	})
}

func (h *Handler) handleHealthLive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "UP"})
}

func (h *Handler) handleHealthReady(w http.ResponseWriter, r *http.Request) {
	ready := true
	reason := ""
	if h.readyFn != nil && !h.readyFn() {
		ready = false
		reason = "warming"
	}
	if err := h.svc.Ping(r.Context()); err != nil {
		ready = false
		reason = "database: " + err.Error()
	}
	code := 200
	if !ready {
		code = 503
	}
	writeJSON(w, code, map[string]any{
		"status": map[bool]string{true: "READY", false: "NOT_READY"}[ready],
		"reason": reason,
	})
}

type dtEdge struct {
	ParentPurl string `json:"parentPurl"`
	ChildPurl  string `json:"childPurl"`
	Source     string `json:"source"`
}

func edgeToDTO(e domain.ComponentEdge) dtEdge {
	return dtEdge{ParentPurl: e.ParentPurl, ChildPurl: e.ChildPurl, Source: e.Source}
}

func (h *Handler) handleComponentEdges(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/component/edges/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)

	child := r.URL.Query().Get("child")
	parent := r.URL.Query().Get("parent")
	branch := requestedBranch(r)

	var edges []domain.ComponentEdge
	var err error
	switch {
	case child != "":
		edges, err = h.svc.ListEdgeParentsForBranch(r.Context(), projectID, branch, child)
	case parent != "":
		edges, err = h.svc.ListEdgeChildrenForBranch(r.Context(), projectID, branch, parent)
	default:
		edges, err = h.svc.ListEdgesForBranch(r.Context(), projectID, branch)
	}
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	dtos := make([]dtEdge, len(edges))
	for i, e := range edges {
		dtos[i] = edgeToDTO(e)
	}
	writeJSON(w, 200, dtos)
}

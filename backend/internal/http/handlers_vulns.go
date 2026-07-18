package httphandler

import (
	"net/http"
	"strconv"
	"strings"
)

func (h *Handler) handleVulnsByProject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/vulnerability/project/")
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

	seen := map[string]bool{}
	var vulns []dtVulnerability
	for _, f := range findings {
		id := f.Vulnerability.ID
		if seen[id] {
			continue
		}
		seen[id] = true
		source := "NVD"
		if strings.HasPrefix(id, "GHSA-") {
			source = "GITHUB"
		}
		if strings.HasPrefix(id, "OSV-") {
			source = "OSV"
		}
		vulns = append(vulns, dtVulnerability{
			UUID:      id,
			Source:    source,
			VulnID:    id,
			Title:     f.Vulnerability.Summary,
			Severity:  f.Vulnerability.Severity,
			CvssV3:    f.Vulnerability.CVSS3,
			EpssScore: f.Vulnerability.EPSS,
			KEV:       f.Vulnerability.InKEV,
		})
	}
	if vulns == nil {
		vulns = []dtVulnerability{}
	}

	total := len(vulns)
	page, size := parsePagination(r)
	vulns = paginate(vulns, page, size)

	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	writeJSON(w, 200, vulns)
}

func (h *Handler) handleVulnByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/vulnerability/")
	if strings.HasPrefix(rest, "project/") {
		h.handleVulnsByProject(w, r)
		return
	}
	v, err := h.svc.GetVulnerabilityByUUID(r.Context(), rest)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	source := "NVD"
	if strings.HasPrefix(v.ID, "GHSA-") {
		source = "GITHUB"
	} else if strings.HasPrefix(v.ID, "OSV-") {
		source = "OSV"
	}

	writeJSON(w, 200, dtVulnerability{
		UUID:         v.ID,
		Source:       source,
		VulnID:       v.ID,
		Title:        v.Summary,
		Severity:     v.Severity,
		CvssV3:       v.CVSS3,
		CvssV2:       v.CVSS2,
		EpssScore:    v.EPSS,
		KEV:          v.InKEV,
		HasPoC:       v.HasPoC,
		Fix:          v.Fix,
		FixedVersion: v.FixedVersion,
		FixAvailable: v.FixAvailable,
		Aliases:      v.Aliases,
		References:   v.Refs,
	})
}

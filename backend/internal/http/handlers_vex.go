package httphandler

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
	"sca-go/internal/service"
)

type vexRatingSource struct {
	Name string `json:"name,omitempty"`
}

type vexRating struct {
	Source   *vexRatingSource `json:"source,omitempty"`
	Score    float64          `json:"score,omitempty"`
	Severity string           `json:"severity,omitempty"`
	Method   string           `json:"method,omitempty"`
	Vector   string           `json:"vector,omitempty"`
}

type vexAffects struct {
	Ref string `json:"ref"`
}

type vexAnalysis struct {
	State         string   `json:"state"`
	Justification string   `json:"justification,omitempty"`
	Response      []string `json:"response,omitempty"`
	Detail        string   `json:"detail,omitempty"`
}

type vexVuln struct {
	BOMRef      string           `json:"bom-ref,omitempty"`
	ID          string           `json:"id"`
	Source      *vexRatingSource `json:"source,omitempty"`
	Ratings     []vexRating      `json:"ratings,omitempty"`
	Description string           `json:"description,omitempty"`
	Recommend   string           `json:"recommendation,omitempty"`
	Analysis    *vexAnalysis     `json:"analysis,omitempty"`
	Affects     []vexAffects     `json:"affects,omitempty"`
}

type vexDocMetaTool struct {
	Vendor string `json:"vendor"`
	Name   string `json:"name"`
}

type vexDocMetaComponent struct {
	Type   string `json:"type"`
	BOMRef string `json:"bom-ref"`
	Name   string `json:"name"`
}

type vexDocMeta struct {
	Timestamp string               `json:"timestamp"`
	Tools     []vexDocMetaTool     `json:"tools"`
	Component *vexDocMetaComponent `json:"component,omitempty"`
}

type vexDoc struct {
	BOMFormat       string     `json:"bomFormat"`
	SpecVersion     string     `json:"specVersion"`
	Version         int        `json:"version"`
	Metadata        vexDocMeta `json:"metadata"`
	Vulnerabilities []vexVuln  `json:"vulnerabilities"`
}

func analysisStateToVEX(state string) (vexState string, response []string, ok bool) {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "EXPLOITABLE":
		return "exploitable", nil, true
	case "NOT_AFFECTED":
		return "not_affected", nil, true
	case "FALSE_POSITIVE":
		return "false_positive", nil, true
	case "IN_TRIAGE":
		return "in_triage", nil, true
	case "ACCEPTED_RISK":
		return "exploitable", []string{"will_not_fix"}, true
	default:
		return "", nil, false
	}
}

// vexStateToAnalysis is the inverse of analysisStateToVEX: it maps a VEX
// analysis state (as produced by this tool or a compliant one) back to an
// internal analysis state. It round-trips with analysisStateToVEX.
func vexStateToAnalysis(state string, response []string) (analysisState string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "not_affected":
		return "NOT_AFFECTED", true
	case "false_positive":
		return "FALSE_POSITIVE", true
	case "in_triage":
		return "IN_TRIAGE", true
	case "exploitable":
		for _, r := range response {
			if strings.EqualFold(strings.TrimSpace(r), "will_not_fix") {
				return "ACCEPTED_RISK", true
			}
		}
		return "EXPLOITABLE", true
	default:
		return "", false
	}
}

// findingRef reproduces the affects[].ref that writeCycloneDXVEX emits for a
// finding, so imported refs can be matched back to findings.
func findingRef(f domain.Finding) string {
	ref := f.ComponentPurl
	if ref == "" {
		ref = f.ComponentName
		if f.ComponentVersion != "" {
			ref += "@" + f.ComponentVersion
		}
	}
	return ref
}

type vexImportResult struct {
	Status       string   `json:"status"`
	Applied      int      `json:"applied"`
	MatchedVulns int      `json:"matchedVulns"`
	Skipped      int      `json:"skipped"`
	Unmatched    []string `json:"unmatched,omitempty"`
}

// importCycloneDXVEX ingests a CycloneDX VEX document and applies each
// vulnerability's analysis decision to the matching findings of the project,
// going through UpdateFindingAnalysis so the audit trail is recorded.
//
// Matching is by vulnerability ID within the project. When a vulnerability
// carries affects[].ref entries that line up with findings, the decision is
// narrowed to those specific components; otherwise it applies to every finding
// with that ID. Vulnerabilities without an analysis block, or with a state that
// has no internal equivalent, are skipped.
func (h *Handler) importCycloneDXVEX(w http.ResponseWriter, r *http.Request, projectID string, findings []domain.Finding) {
	limitJSONBody(w, r)
	var doc vexDoc
	if err := json.NewDecoder(r.Body).Decode(&doc); err != nil {
		writeError(w, r, 400, "invalid CycloneDX VEX JSON")
		return
	}

	byID := make(map[string][]domain.Finding)
	for _, f := range findings {
		id := strings.ToUpper(strings.TrimSpace(f.Vulnerability.ID))
		if id != "" {
			byID[id] = append(byID[id], f)
		}
	}

	author := "vex-import"
	if p := auth.PrincipalFrom(r.Context()); p != nil && p.Username != "" {
		author = p.Username
	}

	res := vexImportResult{Status: "ok"}
	for _, vv := range doc.Vulnerabilities {
		if vv.Analysis == nil {
			continue
		}
		state, ok := vexStateToAnalysis(vv.Analysis.State, vv.Analysis.Response)
		if !ok {
			res.Skipped++
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(vv.ID))
		candidates := byID[id]
		if len(candidates) == 0 {
			res.Unmatched = append(res.Unmatched, vv.ID)
			continue
		}
		if len(vv.Affects) > 0 {
			refset := make(map[string]bool)
			for _, a := range vv.Affects {
				if a.Ref != "" {
					refset[a.Ref] = true
				}
			}
			var narrowed []domain.Finding
			for _, f := range candidates {
				if refset[findingRef(f)] {
					narrowed = append(narrowed, f)
				}
			}
			if len(narrowed) > 0 {
				candidates = narrowed
			}
		}
		matchedAny := false
		for _, f := range candidates {
			req := service.UpdateAnalysisRequest{
				State:   state,
				Comment: vv.Analysis.Detail,
				Author:  author,
			}
			if err := h.svc.UpdateFindingAnalysis(r.Context(), projectID, f.UUID, req); err != nil {
				continue
			}
			res.Applied++
			matchedAny = true
		}
		if matchedAny {
			res.MatchedVulns++
		}
	}

	writeJSON(w, 200, res)
}

func cvssRating(v domain.Vulnerability) (vexRating, bool) {
	sev := strings.ToLower(v.Severity)
	switch sev {
	case "critical", "high", "medium", "low", "info", "none":
	case "":
		sev = ""
	default:
		sev = "unknown"
	}
	switch {
	case v.CVSS4 > 0:
		return vexRating{Score: v.CVSS4, Severity: sev, Method: "CVSSv4", Vector: v.CVSS4Vector}, true
	case v.CVSS3 > 0:
		return vexRating{Score: v.CVSS3, Severity: sev, Method: "CVSSv31", Vector: v.CVSS3Vector}, true
	case v.CVSS2 > 0:
		return vexRating{Score: v.CVSS2, Severity: sev, Method: "CVSSv2", Vector: v.CVSS2Vector}, true
	case sev != "":
		return vexRating{Severity: sev, Method: "other"}, true
	}
	return vexRating{}, false
}

func writeCycloneDXVEX(w http.ResponseWriter, projectID string, findings []domain.Finding) {
	vulns := make([]vexVuln, 0, len(findings))
	for _, f := range findings {
		v := f.Vulnerability
		src := sourceName(v)
		vv := vexVuln{
			BOMRef:      f.UUID,
			ID:          v.ID,
			Description: v.Summary,
		}
		if src != "" {
			vv.Source = &vexRatingSource{Name: src}
		}
		if r, ok := cvssRating(v); ok {
			if src != "" {
				r.Source = &vexRatingSource{Name: src}
			}
			vv.Ratings = []vexRating{r}
		}
		if v.FixAvailable && v.FixedVersion != "" {
			vv.Recommend = "Upgrade " + f.ComponentName + " to " + v.FixedVersion
		}
		ref := f.ComponentPurl
		if ref == "" {
			ref = f.ComponentName
			if f.ComponentVersion != "" {
				ref += "@" + f.ComponentVersion
			}
		}
		if ref != "" {
			vv.Affects = []vexAffects{{Ref: ref}}
		}
		if state, resp, ok := analysisStateToVEX(f.AnalysisState); ok {
			vv.Analysis = &vexAnalysis{
				State:    state,
				Response: resp,
				Detail:   f.AnalysisComment,
			}
		} else if f.Suppressed {
			vv.Analysis = &vexAnalysis{State: "not_affected", Detail: f.AnalysisComment}
		}
		vulns = append(vulns, vv)
	}

	doc := vexDoc{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: vexDocMeta{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools:     []vexDocMetaTool{{Vendor: "Wolfee", Name: "Wolfee SCA"}},
			Component: &vexDocMetaComponent{Type: "application", BOMRef: projectID, Name: projectID},
		},
		Vulnerabilities: vulns,
	}

	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; version=1.5")
	w.Header().Set("Content-Disposition", `attachment; filename="wolfee-vex-`+sanitizeFilename(projectID)+`.json"`)
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(doc)
}

func sourceName(v domain.Vulnerability) string {
	id := strings.ToUpper(v.ID)
	switch {
	case strings.HasPrefix(id, "CVE-"):
		return "NVD"
	case strings.HasPrefix(id, "GHSA-"):
		return "GitHub Advisories"
	case strings.HasPrefix(id, "MAL-"), strings.HasPrefix(id, "OSV-"):
		return "OSV"
	}
	return ""
}

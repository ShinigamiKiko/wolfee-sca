package httphandler

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"sca-go/internal/domain"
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

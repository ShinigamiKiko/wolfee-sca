package httphandler

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"sca-go/internal/modules"
	"sca-go/internal/modules/localdata"
)

var cveIDPattern = regexp.MustCompile(`^[A-Z]+-[A-Z0-9]+(-[A-Z0-9]+)+$`)

type cveDetailResponse struct {
	ID      string             `json:"id"`
	CVE     string             `json:"cve,omitempty"`
	CVSS    *modules.CVSSEntry `json:"cvss"`
	EPSS    *modules.EPSSScore `json:"epss"`
	InKEV   bool               `json:"inKev"`
	PoCs    []modules.PoCRepo  `json:"pocs"`
	Aliases []string           `json:"aliases"`
	Refs    []string           `json:"refs"`
	Sources struct {
		NVD bool `json:"nvd"`
		OSV bool `json:"osv"`
	} `json:"sources"`
}

func (h *Handler) handleCVEByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/cve/")
	id := strings.ToUpper(strings.TrimSuffix(rest, "/"))
	if id == "" {
		writeError(w, r, 400, "id required")
		return
	}
	if !cveIDPattern.MatchString(id) {
		writeError(w, r, 400, "invalid id")
		return
	}

	ctx := r.Context()

	osv := modules.FetchOSVVulnByIDOrAlias(ctx, id)

	cveID := ""
	if strings.HasPrefix(id, "CVE-") {
		cveID = id
	} else if osv != nil && osv.CVE != "" {
		cveID = strings.ToUpper(osv.CVE)
	}

	resp := cveDetailResponse{
		ID:      id,
		CVE:     cveID,
		PoCs:    []modules.PoCRepo{},
		Aliases: []string{},
		Refs:    []string{},
	}

	if cveID != "" {
		var (
			wg      sync.WaitGroup
			cvssMap map[string]*modules.CVSSEntry
			epssMap map[string]*modules.EPSSScore
			pocMap  map[string][]modules.PoCRepo
		)
		ids := []string{cveID}
		wg.Add(4)
		go func() { defer wg.Done(); cvssMap = modules.FetchCVSS(ctx, ids) }()
		go func() { defer wg.Done(); epssMap = modules.FetchEPSS(ctx, ids) }()
		go func() { defer wg.Done(); pocMap = modules.FetchPoCs(ctx, ids) }()
		go func() { defer wg.Done(); resp.InKEV = localdata.InKEV(cveID) }()
		wg.Wait()

		if cvssMap != nil {
			resp.CVSS = cvssMap[cveID]
		}
		if epssMap != nil {
			resp.EPSS = epssMap[cveID]
		}
		if pocs, ok := pocMap[cveID]; ok && len(pocs) > 0 {
			resp.PoCs = pocs
		}
	}

	if osv != nil {
		resp.Sources.OSV = true
		for _, a := range osv.Aliases {
			a = strings.ToUpper(strings.TrimSpace(a))
			if a != "" && a != id {
				resp.Aliases = append(resp.Aliases, a)
			}
		}
		if osvID := strings.ToUpper(strings.TrimSpace(osv.ID)); osvID != "" && osvID != id {
			seen := false
			for _, a := range resp.Aliases {
				if a == osvID {
					seen = true
					break
				}
			}
			if !seen {
				resp.Aliases = append(resp.Aliases, osvID)
			}
		}
		resp.Refs = append(resp.Refs, osv.Refs...)

		if resp.CVSS == nil {
			entry := &modules.CVSSEntry{}
			if osv.CVSSScore > 0 {
				entry.CVSS3 = &modules.CVSSData{
					Score:    osv.CVSSScore,
					Vector:   osv.CVSSVector,
					Severity: osv.Severity,
					Version:  osv.CVSSVersion,
				}
			}
			if osv.Details != "" {
				entry.Description = osv.Details
			} else if osv.Summary != "" {
				entry.Description = osv.Summary
			}
			if entry.CVSS3 != nil || entry.Description != "" {
				resp.CVSS = entry
			}
		} else if resp.CVSS.Description == "" {
			if osv.Details != "" {
				resp.CVSS.Description = osv.Details
			} else if osv.Summary != "" {
				resp.CVSS.Description = osv.Summary
			}
		}
	}

	if resp.CVSS != nil && (resp.CVSS.CVSS3 != nil || resp.CVSS.CVSS2 != nil) {
		resp.Sources.NVD = true
	}

	writeJSON(w, 200, resp)
}

func (h *Handler) handleCVEBatch(w http.ResponseWriter, r *http.Request) {
	var rawParts []string

	switch r.Method {
	case http.MethodPost:
		var body struct {
			IDs []string `json:"ids"`
		}
		limitJSONBody(w, r)
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return
		}
		rawParts = body.IDs
	case http.MethodGet:
		rawIDs := strings.TrimSpace(r.URL.Query().Get("ids"))
		if rawIDs != "" {
			rawParts = strings.Split(rawIDs, ",")
		}
	default:
		writeError(w, r, 405, "POST or GET required")
		return
	}

	if len(rawParts) == 0 {
		writeJSON(w, 200, map[string]interface{}{})
		return
	}

	ids := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		id := strings.ToUpper(strings.TrimSpace(p))
		if id != "" && cveIDPattern.MatchString(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		writeJSON(w, 200, map[string]interface{}{})
		return
	}

	nvdIdx := localdata.NVDIndex()
	type cvssEntry struct {
		Severity  string  `json:"severity"`
		Score     float64 `json:"score"`
		Vector    string  `json:"vector,omitempty"`
		Score2    float64 `json:"score2,omitempty"`
		Severity2 string  `json:"severity2,omitempty"`
	}
	result := make(map[string]*cvssEntry, len(ids))
	for _, id := range ids {
		e, ok := nvdIdx[id]
		if !ok || e == nil {
			result[id] = nil
			continue
		}
		entry := &cvssEntry{}
		if e.CVSS3Score > 0 {
			entry.Score = e.CVSS3Score
			entry.Vector = e.CVSS3Vector
			entry.Severity = e.CVSS3Sev
			if entry.Severity == "" {
				entry.Severity = localdata.ScoreToSeverity(e.CVSS3Score)
			}
		}
		if e.CVSS2Score > 0 {
			entry.Score2 = e.CVSS2Score
			entry.Severity2 = e.CVSS2Sev
			if entry.Severity2 == "" {
				entry.Severity2 = localdata.ScoreToSeverity(e.CVSS2Score)
			}
			if entry.Severity == "" {
				entry.Severity = entry.Severity2
				entry.Score = entry.Score2
			}
		}
		result[id] = entry
	}

	writeJSON(w, 200, result)
}

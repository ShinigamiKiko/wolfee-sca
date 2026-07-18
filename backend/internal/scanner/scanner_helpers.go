package scanner

import (
	"context"
	"fmt"
	"strings"

	"sca-go/internal/modules"
)

func stripMalwareVulns(vulns []modules.Vuln) []modules.Vuln {
	if len(vulns) == 0 {
		return vulns
	}
	out := vulns[:0]
	for _, v := range vulns {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(v.ID)), "MAL-") {
			continue
		}
		out = append(out, v)
	}
	return out
}

func firstMalwareAlias(v modules.Vuln) string {
	for _, a := range v.Aliases {
		t := strings.TrimSpace(a)
		if strings.HasPrefix(strings.ToUpper(t), "MAL-") {
			return t
		}
	}
	return ""
}

func promoteMalwareAliases(ev *modules.EnrichedVuln) {
	if ev == nil {
		return
	}
	mal := firstMalwareAlias(ev.Vuln)
	if mal == "" {
		return
	}
	ev.IsMalware = true
	ev.MalwareRef = mal
	if isUnknown(ev.Severity) {
		ev.Severity = "CRITICAL"
	}
}

func promoteGitHubMalwareAdvisory(ev *modules.EnrichedVuln, adv *modules.GitHubAdvisory) {
	if ev == nil || adv == nil || !adv.IsMalware() {
		return
	}
	ev.IsMalware = true
	if ev.MalwareRef == "" {
		ev.MalwareRef = "https://github.com/advisories/" + adv.Vuln.ID
	}
	if isUnknown(ev.Severity) {
		ev.Severity = "CRITICAL"
	}
}

var sevOrder = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "NONE"}

func topSeverity(c modules.SeverityCounts) string {
	for _, s := range sevOrder {
		switch s {
		case "CRITICAL":
			if c.CRITICAL > 0 {
				return s
			}
		case "HIGH":
			if c.HIGH > 0 {
				return s
			}
		case "MEDIUM":
			if c.MEDIUM > 0 {
				return s
			}
		case "LOW":
			if c.LOW > 0 {
				return s
			}
		case "UNKNOWN":
			if c.UNKNOWN > 0 {
				return s
			}
		}
	}
	return "NONE"
}

func countSev(vulns []modules.EnrichedVuln) modules.SeverityCounts {
	var c modules.SeverityCounts
	for _, v := range vulns {
		switch v.Severity {
		case "CRITICAL":
			c.CRITICAL++
		case "HIGH":
			c.HIGH++
		case "MEDIUM":
			c.MEDIUM++
		case "LOW":
			c.LOW++
		default:
			c.UNKNOWN++
		}
	}
	return c
}

func mergeVulns(sources ...[]modules.Vuln) []modules.Vuln {
	seen := make(map[string]struct{})
	var out []modules.Vuln
	for _, vulns := range sources {
		for _, v := range vulns {
			key := v.ID
			if v.CVE != "" {
				key = v.CVE
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func isUnknown(sev string) bool {
	return sev == "" || sev == "UNKNOWN" || sev == "NONE"
}

func depKey(d modules.Dependency) string {
	return d.System + ":" + d.Name + "@" + d.Version
}

func indexAdvisoryKeys(dst map[string]*modules.GitHubAdvisory, adv *modules.GitHubAdvisory) {
	if adv == nil {
		return
	}
	if adv.Vuln.ID != "" {
		dst[adv.Vuln.ID] = adv
	}
	if adv.Vuln.CVE != "" {
		dst[adv.Vuln.CVE] = adv
	}
	for _, alias := range adv.Vuln.Aliases {
		if alias != "" {
			dst[alias] = adv
		}
	}
}

func findGitHubAdvisory(ghAdvMap map[string]*modules.GitHubAdvisory, v modules.Vuln) *modules.GitHubAdvisory {
	if adv, ok := ghAdvMap[v.ID]; ok {
		return adv
	}
	if v.CVE != "" {
		if adv, ok := ghAdvMap[v.CVE]; ok {
			return adv
		}
	}
	for _, alias := range v.Aliases {
		if adv, ok := ghAdvMap[alias]; ok {
			return adv
		}
	}
	return nil
}

func enrichWithOSV(ctx context.Context, v modules.Vuln, cache map[string]*modules.Vuln) modules.Vuln {
	needs := v.Summary == "" || v.Details == "" || v.Published == "" || v.Fix == "" || len(v.Refs) == 0 || len(v.Aliases) == 0
	if !needs {
		return v
	}
	orig := v

	keys := make([]string, 0, 2+len(v.Aliases))
	if v.ID != "" {
		keys = append(keys, v.ID)
	}
	if v.CVE != "" {
		keys = append(keys, v.CVE)
	}
	keys = append(keys, v.Aliases...)

	if len(keys) == 0 {
		fmt.Printf("[scanner][osv-enrich] no lookup keys for vuln id=%q cve=%q\n", v.ID, v.CVE)
		return v
	}

	found := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		if cached, ok := cache[key]; ok {
			fmt.Printf("[scanner][osv-enrich] cache hit key=%s for vuln id=%q cve=%q\n", key, v.ID, v.CVE)
			v = modules.MergeWithOSV(v, cached)
			found = true
			continue
		}
		if osv := modules.FetchOSVVulnByIDOrAlias(ctx, key); osv != nil {
			cache[key] = osv
			if osv.ID != "" {
				cache[osv.ID] = osv
			}
			if osv.CVE != "" {
				cache[osv.CVE] = osv
			}
			for _, a := range osv.Aliases {
				cache[a] = osv
			}
			v = modules.MergeWithOSV(v, osv)
			found = true
			fmt.Printf("[scanner][osv-enrich] merged key=%s -> osv_id=%s for vuln id=%q cve=%q\n", key, osv.ID, v.ID, v.CVE)
		}
	}
	if !found {
		fmt.Printf("[scanner][osv-enrich] miss for vuln id=%q cve=%q aliases=%d\n", orig.ID, orig.CVE, len(orig.Aliases))
		return v
	}
	fmt.Printf(
		"[scanner][osv-enrich] result id=%q cve=%q summary:%t->%t details:%t->%t refs:%d->%d aliases:%d->%d\n",
		v.ID, v.CVE,
		orig.Summary != "", v.Summary != "",
		orig.Details != "", v.Details != "",
		len(orig.Refs), len(v.Refs),
		len(orig.Aliases), len(v.Aliases),
	)
	return v
}

package modules

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"sca-go/internal/cache"
)

const ghAdvBase = "https://api.github.com/advisories"

var ghToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))

var ghsaCache = cache.NewPersistent[*GitHubAdvisory](nil, "ghsa", 7*24*time.Hour)

func attachGHSAPersistence(db any) { ghsaCache.AttachDB(db) }

type ghCVSS struct {
	Score  float64 `json:"score"`
	Vector string  `json:"vector_string"`
}

type ghEPSS struct {
	Percentage float64 `json:"percentage"`
	Percentile float64 `json:"percentile"`
}

type ghRef struct {
	URL string `json:"url"`
}

type ghIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type ghPackage struct {
	Name string `json:"name"`
}

type ghPatch struct {
	Identifier string `json:"identifier"`
}

type ghVulnItem struct {
	Package                ghPackage `json:"package"`
	VulnerableVersionRange string    `json:"vulnerable_version_range"`
	VulnerableFunctions    []string  `json:"vulnerable_functions"`
	FirstPatchedVersion    ghPatch   `json:"first_patched_version"`
}

type ghAdvisoryResp struct {
	GHSAID       string         `json:"ghsa_id"`
	CVEID        string         `json:"cve_id"`
	Severity     string         `json:"severity"`
	AdvisoryType string         `json:"advisory_type"`
	Summary      string         `json:"summary"`
	Description  string         `json:"description"`
	PublishedAt  string         `json:"published_at"`
	References   []ghRef        `json:"references"`
	Identifiers  []ghIdentifier `json:"identifiers"`
	CVSS         *ghCVSS        `json:"cvss"`
	EPSS         *ghEPSS        `json:"epss"`
	Vulns        []ghVulnItem   `json:"vulnerabilities"`
}

type GitHubAdvisory struct {
	Vuln         Vuln
	EPSS         *EPSSScore
	CVSS         *CVSSEntry
	AdvisoryType string
}

func (a *GitHubAdvisory) IsMalware() bool {
	if a == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(a.AdvisoryType), "malware")
}

func fetchGitHubAdvisory(ctx context.Context, ghsaID string) *GitHubAdvisory {
	if cached, ok := ghsaCache.Get(ghsaID); ok {
		return cached
	}

	if !externalDepsEnabled() {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	url := ghAdvBase + "/" + ghsaID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if ghToken != "" {
		req.Header.Set("Authorization", "Bearer "+ghToken)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		fmt.Printf("[GH Advisory] %s fetch error: %v\n", ghsaID, err)
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		fmt.Printf("[GH Advisory] %s: HTTP %d — set GITHUB_TOKEN env var\n", ghsaID, resp.StatusCode)
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Printf("[GH Advisory] %s: HTTP %d\n", ghsaID, resp.StatusCode)
		return nil
	}

	var d ghAdvisoryResp
	if err := decodeBody(resp, &d); err != nil {
		return nil
	}

	aliases := []string{}
	if d.CVEID != "" {
		aliases = append(aliases, d.CVEID)
	}
	for _, it := range d.Identifiers {
		if it.Value != "" && it.Value != d.GHSAID {
			aliases = append(aliases, it.Value)
		}
	}

	refs := make([]string, 0, len(d.References)+1)
	if d.GHSAID != "" {
		refs = append(refs, fmt.Sprintf("https://github.com/advisories/%s", d.GHSAID))
	}
	for _, r := range d.References {
		if r.URL != "" {
			refs = append(refs, r.URL)
		}
	}

	functions := []string{}
	fix := ""
	for _, v := range d.Vulns {
		functions = append(functions, v.VulnerableFunctions...)
		if fix == "" && v.FirstPatchedVersion.Identifier != "" {
			fix = v.FirstPatchedVersion.Identifier
		}
	}

	adv := &GitHubAdvisory{
		Vuln: Vuln{
			ID:           d.GHSAID,
			Summary:      d.Summary,
			Details:      d.Description,
			Published:    d.PublishedAt,
			Severity:     strings.ToUpper(d.Severity),
			Fix:          fix,
			FixedVersion: fix,
			Aliases:      uniqStrings(aliases),
			Refs:         uniqStrings(refs),
			CVE:          d.CVEID,
			Functions:    uniqStrings(functions),
		},
		AdvisoryType: d.AdvisoryType,
	}
	for _, item := range d.Vulns {
		if strings.TrimSpace(item.VulnerableVersionRange) != "" {
			adv.Vuln.VersionRanges = append(adv.Vuln.VersionRanges, item.VulnerableVersionRange)
		}
	}

	if d.EPSS != nil {
		adv.EPSS = &EPSSScore{EPSS: d.EPSS.Percentage, Percentile: d.EPSS.Percentile}
	}
	if d.CVSS != nil {
		sev := strings.ToUpper(d.Severity)
		if sev == "" {
			switch {
			case d.CVSS.Score >= 9:
				sev = "CRITICAL"
			case d.CVSS.Score >= 7:
				sev = "HIGH"
			case d.CVSS.Score >= 4:
				sev = "MEDIUM"
			default:
				sev = "LOW"
			}
		}
		adv.CVSS = &CVSSEntry{CVSS3: &CVSSData{Score: d.CVSS.Score, Vector: d.CVSS.Vector, Severity: sev}}
	}

	ghsaCache.Set(ghsaID, adv)
	return adv
}

func FetchGitHubAdvisories(ctx context.Context, ghsaIDs []string) map[string]*GitHubAdvisory {
	if !externalDepsEnabled() {
		return nil
	}
	if isLocalDataAvailable() {
		return nil
	}
	out := map[string]*GitHubAdvisory{}
	for _, id := range uniqStrings(ghsaIDs) {
		id = strings.TrimSpace(id)
		if !strings.HasPrefix(id, "GHSA-") {
			continue
		}
		if adv := fetchGitHubAdvisory(ctx, id); adv != nil {
			out[id] = adv
		}
	}
	return out
}

func uniqStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func isUnknownSeverity(s string) bool {
	s = strings.ToUpper(strings.TrimSpace(s))
	return s == "" || s == "UNKNOWN" || s == "NONE"
}

func MergeWithGitHubAdvisory(v Vuln, adv *GitHubAdvisory) Vuln {
	if adv == nil {
		return v
	}
	if v.ID == "" {
		v.ID = adv.Vuln.ID
	}
	if v.CVE == "" {
		v.CVE = adv.Vuln.CVE
	}
	if isUnknownSeverity(v.Severity) && !isUnknownSeverity(adv.Vuln.Severity) {
		v.Severity = adv.Vuln.Severity
	}
	if v.Summary == "" {
		v.Summary = adv.Vuln.Summary
	}
	if v.Details == "" {
		v.Details = adv.Vuln.Details
	}
	if v.Published == "" {
		v.Published = adv.Vuln.Published
	}
	if v.Fix == "" {
		v.Fix = adv.Vuln.Fix
	}
	if v.FixedVersion == "" {
		v.FixedVersion = adv.Vuln.FixedVersion
	}
	v.Aliases = uniqStrings(append(v.Aliases, adv.Vuln.Aliases...))
	v.Refs = uniqStrings(append(v.Refs, adv.Vuln.Refs...))
	v.Functions = uniqStrings(append(v.Functions, adv.Vuln.Functions...))
	v.VersionRanges = uniqStrings(append(v.VersionRanges, adv.Vuln.VersionRanges...))
	v.AffectedVersions = uniqStrings(append(v.AffectedVersions, adv.Vuln.AffectedVersions...))
	return v
}

func EcosystemToGH(osvEco string) string {
	m := map[string]string{
		"npm":       "npm",
		"pypi":      "pip",
		"maven":     "maven",
		"rubygems":  "gem",
		"go":        "go",
		"crates.io": "cargo",
		"nuget":     "nuget",
		"packagist": "composer",
	}
	key := strings.ToLower(osvEco)
	if v, ok := m[key]; ok {
		return v
	}
	return key
}

func IsUnknownSev(s string) bool {
	return isUnknownSeverity(s)
}

func FetchGitHubAdvisoriesByPackage(ctx context.Context, ecosystem, name, version string) []*GitHubAdvisory {
	if !externalDepsEnabled() {
		return nil
	}
	if isLocalDataAvailable() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	url := fmt.Sprintf("%s?ecosystem=%s&package=%s&per_page=100",
		ghAdvBase,
		strings.ToLower(ecosystem),
		strings.ToLower(name),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if ghToken != "" {
		req.Header.Set("Authorization", "Bearer "+ghToken)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		fmt.Printf("[github_advisory] search %s/%s: %v\n", ecosystem, name, err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 {
		fmt.Printf("[github_advisory] 401 — set GITHUB_TOKEN\n")
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Printf("[github_advisory] search %s/%s HTTP %d\n", ecosystem, name, resp.StatusCode)
		return nil
	}

	var raw []ghAdvisoryResp
	if err := decodeBody(resp, &raw); err != nil {
		return nil
	}
	fmt.Printf("[github_advisory] %s/%s → %d advisories\n", ecosystem, name, len(raw))

	out := make([]*GitHubAdvisory, 0, len(raw))
	for _, d := range raw {
		if !githubAdvisoryAffectsVersion(d.Vulns, version) {
			continue
		}
		aliases := []string{}
		if d.CVEID != "" {
			aliases = append(aliases, d.CVEID)
		}
		for _, it := range d.Identifiers {
			if it.Value != "" && it.Value != d.GHSAID {
				aliases = append(aliases, it.Value)
			}
		}
		refs := []string{}
		if d.GHSAID != "" {
			refs = append(refs, fmt.Sprintf("https://github.com/advisories/%s", d.GHSAID))
		}
		for _, r := range d.References {
			if r.URL != "" {
				refs = append(refs, r.URL)
			}
		}

		var functions []string
		fix := ""
		for _, v := range d.Vulns {
			functions = append(functions, v.VulnerableFunctions...)
			if fix == "" && v.FirstPatchedVersion.Identifier != "" {
				fix = v.FirstPatchedVersion.Identifier
			}
		}

		sev := strings.ToUpper(d.Severity)
		adv := &GitHubAdvisory{
			Vuln: Vuln{
				ID:           d.GHSAID,
				Summary:      d.Summary,
				Details:      d.Description,
				Published:    d.PublishedAt,
				Severity:     sev,
				Fix:          fix,
				FixedVersion: fix,
				Aliases:      uniqStrings(aliases),
				Refs:         uniqStrings(refs),
				CVE:          d.CVEID,
				Functions:    uniqStrings(functions),
			},
			AdvisoryType: d.AdvisoryType,
		}
		for _, item := range d.Vulns {
			if strings.TrimSpace(item.VulnerableVersionRange) != "" {
				adv.Vuln.VersionRanges = append(adv.Vuln.VersionRanges, item.VulnerableVersionRange)
			}
		}
		if d.EPSS != nil {
			adv.EPSS = &EPSSScore{EPSS: d.EPSS.Percentage, Percentile: d.EPSS.Percentile}
		}
		if d.CVSS != nil {
			if sev == "" {
				switch {
				case d.CVSS.Score >= 9:
					sev = "CRITICAL"
				case d.CVSS.Score >= 7:
					sev = "HIGH"
				case d.CVSS.Score >= 4:
					sev = "MEDIUM"
				default:
					sev = "LOW"
				}
				adv.Vuln.Severity = sev
			}
			adv.CVSS = &CVSSEntry{CVSS3: &CVSSData{Score: d.CVSS.Score, Vector: d.CVSS.Vector, Severity: sev}}
		}
		out = append(out, adv)
	}
	return out
}

func githubAdvisoryAffectsVersion(vulns []ghVulnItem, version string) bool {
	for _, vuln := range vulns {
		if strings.TrimSpace(vuln.VulnerableVersionRange) != "" && versionSatisfiesRange(version, vuln.VulnerableVersionRange) {
			return true
		}
	}
	return false
}

package modules

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

const vulndbBase = "https://vulndb.cyberriskanalytics.com/api/v1"

type vulndbVuln struct {
	VulndbID      int    `json:"vulndb_id"`
	Title         string `json:"title"`
	Description   string `json:"description"`
	CVSSScore     string `json:"cvss_score"`
	NVDID         string `json:"nvd_id"`
	PublishedDate string `json:"published_date"`
	References    []struct {
		URL string `json:"url"`
	} `json:"ext_references"`
	VulnerableVersionRange string   `json:"vulnerable_version_range"`
	VersionRange           string   `json:"version_range"`
	VersionRanges          []string `json:"version_ranges"`
	AffectedVersions       []string `json:"affected_versions"`
	FixedVersion           string   `json:"fixed_version"`
}
type vulndbResp struct {
	Results []vulndbVuln `json:"results"`
}

func vendorProduct(d Dependency) (string, string) {
	name := strings.ToLower(d.Name)
	if strings.HasPrefix(name, "@") {
		parts := strings.SplitN(strings.TrimPrefix(name, "@"), "/", 2)
		if len(parts) == 2 {
			return parts[0], parts[1]
		}
	}
	if strings.Contains(name, ":") {
		parts := strings.SplitN(name, ":", 2)
		return parts[0], parts[1]
	}
	return name, name
}

func vulndbLookup(ctx context.Context, d Dependency, token string) []Vuln {
	vendor, product := vendorProduct(d)
	cacheKey := vendor + ":" + product
	if v, ok := vulndbCache.Get(cacheKey); ok {
		return v
	}
	if !externalDepsEnabled() {
		return nil
	}
	if !creditAvailable() {
		fmt.Printf("[VULNDB] daily limit reached (%d)\n", vulndbDailyMax)
		return nil
	}

	url := fmt.Sprintf("%s/vulnerabilities/find_by_vendor_and_product?vendor_name=%s&product_name=%s&nested=true&size=50",
		vulndbBase,
		strings.ReplaceAll(vendor, " ", "+"),
		strings.ReplaceAll(product, " ", "+"),
	)
	req, err := newGetRequest(ctx, url)
	if err != nil {
		return vulndbCache.Set(cacheKey, []Vuln{})
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return vulndbCache.Set(cacheKey, []Vuln{})
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return vulndbCache.Set(cacheKey, []Vuln{})
	}
	if resp.StatusCode == 402 {
		fmt.Println("[VULNDB] credits exhausted")
		return nil
	}
	if resp.StatusCode != 200 {
		return vulndbCache.Set(cacheKey, []Vuln{})
	}

	var dr vulndbResp
	if err := decodeBody(resp, &dr); err != nil {
		return vulndbCache.Set(cacheKey, []Vuln{})
	}

	vulns := make([]Vuln, 0, len(dr.Results))
	for _, v := range dr.Results {
		ranges := append([]string{}, v.VersionRanges...)
		if strings.TrimSpace(v.VulnerableVersionRange) != "" {
			ranges = append(ranges, v.VulnerableVersionRange)
		}
		if strings.TrimSpace(v.VersionRange) != "" {
			ranges = append(ranges, v.VersionRange)
		}
		if strings.TrimSpace(v.FixedVersion) != "" {
			ranges = append(ranges, "<"+v.FixedVersion)
		}
		// A VulnDB record without machine-readable affected-version evidence is
		// not safe to attach to a concrete dependency version.
		if len(ranges) == 0 && len(v.AffectedVersions) == 0 {
			continue
		}
		if !anyVersionRangeMatches(d.Version, ranges) && !anyExactVersionMatches(d.Version, v.AffectedVersions) {
			continue
		}
		var score float64
		sev := "UNKNOWN"
		if _, err := fmt.Sscanf(v.CVSSScore, "%f", &score); err == nil {
			sev = sonatypeSev(score)
		}
		refs := make([]string, 0, len(v.References))
		for _, r := range v.References {
			refs = append(refs, r.URL)
		}
		cve := ""
		if strings.HasPrefix(v.NVDID, "CVE-") {
			cve = v.NVDID
		}
		aliases := []string{}
		if cve != "" {
			aliases = []string{cve}
		}
		vulns = append(vulns, Vuln{
			ID: fmt.Sprintf("VULNDB-%d", v.VulndbID), Summary: v.Title,
			Details: v.Description, Published: v.PublishedDate,
			Severity: sev, Aliases: aliases, Refs: refs, CVE: cve,
			VersionRanges: ranges, AffectedVersions: v.AffectedVersions,
		})
	}
	return vulndbCache.Set(cacheKey, vulns)
}

func anyExactVersionMatches(version string, versions []string) bool {
	for _, candidate := range versions {
		if versionsEqual(version, candidate) {
			return true
		}
	}
	return false
}

func anyVersionRangeMatches(version string, ranges []string) bool {
	for _, raw := range ranges {
		if strings.TrimSpace(raw) != "" && versionSatisfiesRange(version, raw) {
			return true
		}
	}
	return false
}

func QueryVulnDB(ctx context.Context, deps []Dependency, knownVulnDeps map[string]bool) map[string][]Vuln {
	result := make(map[string][]Vuln, len(deps))
	if vulndbClientID == "" || vulndbClientSecret == "" {
		return result
	}

	token, err := vulndbGetToken(ctx)
	if err != nil {
		fmt.Printf("[VULNDB] auth failed: %v\n", err)
		return result
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, dep := range deps {
		key := dep.System + ":" + dep.Name + "@" + dep.Version
		if knownVulnDeps[key] {
			continue
		}
		wg.Add(1)
		dep := dep
		go func() {
			defer wg.Done()
			vulns := vulndbLookup(ctx, dep, token)
			if vulns == nil {
				vulns = []Vuln{}
			}
			mu.Lock()
			result[key] = vulns
			mu.Unlock()
		}()
	}
	wg.Wait()
	fmt.Printf("[VULNDB] credits used today: %d/%d\n", vulndbCredits.Load(), vulndbDailyMax)
	return result
}

package modules

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"sca-go/internal/cache"
	"sca-go/internal/modules/localdata"
)

const nvdBase = "https://services.nvd.nist.gov/rest/json/cves/2.0"

var (
	nvdAPIKey      = os.Getenv("NVD_API_KEY")
	nvdCache       = cache.NewPersistent[*CVSSEntry](nil, "nvd", 24*time.Hour)
	nvdConcurrency = func() int {
		if os.Getenv("NVD_API_KEY") != "" {
			return 8
		}
		return 2
	}()
)

func AttachPersistence(db interface{}) {
	if db == nil {
		return
	}
	nvdCache.AttachDB(db)
	attachVulnDBPersistence(db)
	attachDepsDevPersistence(db)
	attachGHSAPersistence(db)
	attachSonatypePersistence(db)
}

func PruneAllPersistentCaches(ctx context.Context) {
	_, _ = nvdCache.PruneDB(ctx)
	_, _ = vulndbCache.PruneDB(ctx)
	_, _ = depGraphCache.PruneDB(ctx)
	_, _ = ghsaCache.PruneDB(ctx)
	_, _ = sonatypeCache.PruneDB(ctx)
	nvdCache.Prune()
	vulndbCache.Prune()
	depGraphCache.Prune()
	ghsaCache.Prune()
	sonatypeCache.Prune()
}

func init() {
	if nvdAPIKey != "" {
		fmt.Printf("[NVD] API key set — concurrency %d\n", nvdConcurrency)
	} else {
		fmt.Printf("[NVD] No API key — concurrency %d (set NVD_API_KEY for faster scans)\n", nvdConcurrency)
	}
}

type nvdResp struct {
	Vulnerabilities []struct {
		CVE struct {
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V31 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						VectorString string  `json:"vectorString"`
						BaseSeverity string  `json:"baseSeverity"`
						Version      string  `json:"version"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
				V30 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						VectorString string  `json:"vectorString"`
						BaseSeverity string  `json:"baseSeverity"`
						Version      string  `json:"version"`
					} `json:"cvssData"`
				} `json:"cvssMetricV30"`
				V2 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						VectorString string  `json:"vectorString"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV2"`
			} `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Vulnerable            bool   `json:"vulnerable"`
						VersionStartIncluding string `json:"versionStartIncluding"`
						VersionStartExcluding string `json:"versionStartExcluding"`
						VersionEndIncluding   string `json:"versionEndIncluding"`
						VersionEndExcluding   string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func fetchOneNVD(ctx context.Context, cveID string) *CVSSEntry {
	if v, ok := nvdCache.Get(cveID); ok {
		return v
	}

	if !externalDepsEnabled() {
		return nvdCache.Set(cveID, nil)
	}

	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	u := nvdBase + "?cveId=" + url.QueryEscape(cveID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nvdCache.Set(cveID, nil)
	}
	req.Header.Set("Accept", "application/json")
	if nvdAPIKey != "" {
		req.Header.Set("apiKey", nvdAPIKey)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nvdCache.Set(cveID, nil)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 {
		fmt.Printf("[NVD] 429 rate limit for %s\n", cveID)
		return nil
	}
	if resp.StatusCode != 200 {
		return nvdCache.Set(cveID, nil)
	}

	var d nvdResp
	if err := decodeBody(resp, &d); err != nil {
		return nvdCache.Set(cveID, nil)
	}
	if len(d.Vulnerabilities) == 0 {
		return nvdCache.Set(cveID, nil)
	}

	cve := d.Vulnerabilities[0].CVE
	m := cve.Metrics
	entry := &CVSSEntry{}

	if len(m.V31) > 0 {
		v := m.V31[0].CVSSData
		entry.CVSS3 = &CVSSData{Score: v.BaseScore, Vector: v.VectorString, Severity: v.BaseSeverity, Version: v.Version}
	} else if len(m.V30) > 0 {
		v := m.V30[0].CVSSData
		entry.CVSS3 = &CVSSData{Score: v.BaseScore, Vector: v.VectorString, Severity: v.BaseSeverity, Version: v.Version}
	}
	if len(m.V2) > 0 {
		v := m.V2[0].CVSSData
		entry.CVSS2 = &CVSSData{Score: v.BaseScore, Vector: v.VectorString, Severity: v.BaseSeverity}
	}
	for _, desc := range cve.Descriptions {
		if desc.Lang == "en" {
			entry.Description = desc.Value
			break
		}
	}
	for _, configuration := range cve.Configurations {
		for _, node := range configuration.Nodes {
			for _, match := range node.CPEMatch {
				if !match.Vulnerable {
					continue
				}
				lower := ""
				if match.VersionStartIncluding != "" {
					lower = ">=" + match.VersionStartIncluding
				} else if match.VersionStartExcluding != "" {
					lower = ">" + match.VersionStartExcluding
				}
				upper := ""
				if match.VersionEndIncluding != "" {
					upper = "<=" + match.VersionEndIncluding
				} else if match.VersionEndExcluding != "" {
					upper = "<" + match.VersionEndExcluding
				}
				if lower != "" || upper != "" {
					entry.VersionRanges = append(entry.VersionRanges, strings.TrimSpace(lower+" "+upper))
				}
			}
		}
	}

	return nvdCache.Set(cveID, entry)
}

func FetchCVSS(ctx context.Context, cveIDs []string) map[string]*CVSSEntry {
	if len(cveIDs) == 0 {
		return map[string]*CVSSEntry{}
	}

	idx := localdata.NVDIndex()
	if len(idx) > 0 {
		cached := make(map[string]*CVSSEntry, len(cveIDs))
		for _, id := range cveIDs {
			if e, ok := idx[id]; ok && e != nil {
				entry := &CVSSEntry{Description: e.Description, VersionRanges: e.VersionRanges}
				if e.CVSS3Score > 0 {
					entry.CVSS3 = &CVSSData{
						Score: e.CVSS3Score, Vector: e.CVSS3Vector,
						Severity: e.CVSS3Sev, Version: "3.1",
					}
				}
				if e.CVSS2Score > 0 {
					entry.CVSS2 = &CVSSData{
						Score: e.CVSS2Score, Vector: e.CVSS2Vector, Severity: e.CVSS2Sev,
					}
				}
				cached[id] = entry
			}
		}
		return cached
	}

	type result struct {
		id  string
		val *CVSSEntry
	}

	jobs := make(chan string, len(cveIDs))
	out := make(chan result, len(cveIDs))

	var wg sync.WaitGroup
	workers := nvdConcurrency
	if len(cveIDs) < workers {
		workers = len(cveIDs)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				out <- result{id: id, val: fetchOneNVD(ctx, id)}
			}
		}()
	}

	for _, id := range cveIDs {
		jobs <- id
	}
	close(jobs)

	go func() { wg.Wait(); close(out) }()

	m := make(map[string]*CVSSEntry, len(cveIDs))
	for r := range out {
		m[r.id] = r.val
	}
	return m
}

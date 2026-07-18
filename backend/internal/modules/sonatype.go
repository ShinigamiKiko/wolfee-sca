package modules

import (
	"context"
	"fmt"
	"os"
	"time"

	"sca-go/internal/cache"
)

const (
	sonatypeURL   = "https://ossindex.sonatype.org/api/v3/component-report"
	sonatypeBatch = 128
)

var (
	sonatypeUser  = os.Getenv("SONATYPE_USER")
	sonatypeToken = os.Getenv("SONATYPE_TOKEN")

	sonatypeCache = cache.NewPersistent[[]Vuln](nil, "sonatype", 24*time.Hour)
)

func attachSonatypePersistence(db any) { sonatypeCache.AttachDB(db) }

func init() {
	if sonatypeUser != "" && sonatypeToken != "" {
		fmt.Println("[SONATYPE] credentials set — higher rate limits active")
	} else {
		fmt.Println("[SONATYPE] no credentials — set SONATYPE_USER + SONATYPE_TOKEN")
	}
}

type sonatypeReq struct {
	Coordinates []string `json:"coordinates"`
}

type sonatypeVuln struct {
	ID          string  `json:"id"`
	DisplayName string  `json:"displayName"`
	Title       string  `json:"title"`
	Description string  `json:"description"`
	CVSSScore   float64 `json:"cvssScore"`
	CVSSVector  string  `json:"cvssVector"`
	CWE         string  `json:"cwe"`
	CVEName     string  `json:"cveName"`
	Reference   string  `json:"reference"`
	ExternalRef string  `json:"externalReferences"`
}

type sonatypeComponent struct {
	Coordinates     string         `json:"coordinates"`
	Description     string         `json:"description"`
	Reference       string         `json:"reference"`
	Vulnerabilities []sonatypeVuln `json:"vulnerabilities"`
}

func sonatypeSev(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func sonatypeFetchBatch(ctx context.Context, purls []string) ([]sonatypeComponent, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	body := sonatypeReq{Coordinates: purls}

	b, err := marshalJSON(body)
	if err != nil {
		return nil, err
	}

	req, err := newPostRequest(ctx, sonatypeURL, b)
	if err != nil {
		return nil, err
	}

	if sonatypeUser != "" && sonatypeToken != "" {
		req.SetBasicAuth(sonatypeUser, sonatypeToken)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 {
		return nil, fmt.Errorf("sonatype: invalid credentials")
	}
	if resp.StatusCode == 429 {
		return nil, fmt.Errorf("sonatype: rate limit hit")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("sonatype: HTTP %d", resp.StatusCode)
	}

	var components []sonatypeComponent
	if err := decodeBody(resp, &components); err != nil {
		return nil, err
	}
	return components, nil
}

type SonatypeResult struct {
	PURL  string
	Vulns []Vuln
}

func QuerySonatype(ctx context.Context, deps []Dependency) map[string][]Vuln {
	result := make(map[string][]Vuln, len(deps))

	if !externalDepsEnabled() {
		return result
	}

	type purlDep struct {
		purl string
		dep  Dependency
	}
	var items []purlDep
	var uncached []purlDep
	cacheHits := 0
	for _, d := range deps {
		p := BuildPURL(d)
		if p == "" {
			continue
		}
		items = append(items, purlDep{purl: p, dep: d})
		if cached, ok := sonatypeCache.Get(p); ok {
			result[p] = cached
			cacheHits++
			continue
		}
		result[p] = []Vuln{}
		uncached = append(uncached, purlDep{purl: p, dep: d})
	}

	if len(items) == 0 {
		return result
	}
	if cacheHits > 0 {
		fmt.Printf("[SONATYPE] cache hit %d / %d purls\n", cacheHits, len(items))
	}
	if len(uncached) == 0 {
		return result
	}

	for i := 0; i < len(uncached); i += sonatypeBatch {
		end := i + sonatypeBatch
		if end > len(uncached) {
			end = len(uncached)
		}
		batch := uncached[i:end]

		purls := make([]string, len(batch))
		for j, it := range batch {
			purls[j] = it.purl
		}

		components, err := sonatypeFetchBatch(ctx, purls)
		if err != nil {
			fmt.Printf("[SONATYPE] batch error: %v\n", err)
			continue
		}

		byPURL := make(map[string]sonatypeComponent, len(components))
		for _, c := range components {
			byPURL[c.Coordinates] = c
		}

		for _, it := range batch {
			comp, ok := byPURL[it.purl]
			if !ok {
				sonatypeCache.Set(it.purl, []Vuln{})
				continue
			}
			vulns := make([]Vuln, 0, len(comp.Vulnerabilities))
			for _, v := range comp.Vulnerabilities {
				cve := v.CVEName
				aliases := []string{}
				if cve != "" {
					aliases = []string{cve}
				}
				refs := []string{}
				if v.Reference != "" {
					refs = append(refs, v.Reference)
				}
				vulns = append(vulns, Vuln{
					ID:       v.ID,
					Summary:  v.Title,
					Details:  v.Description,
					Severity: sonatypeSev(v.CVSSScore),
					Aliases:  aliases,
					Refs:     refs,
					CVE:      cve,
				})
			}
			result[it.purl] = vulns
			sonatypeCache.Set(it.purl, vulns)
		}
	}

	fmt.Printf("[SONATYPE] scanned %d components (%d fresh, %d cached)\n", len(items), len(uncached), cacheHits)
	return result
}

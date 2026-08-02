package modules

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const osvBase = "https://api.osv.dev/v1"

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}
type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version,omitempty"`
}
type osvBatchReq struct {
	Queries []osvQuery `json:"queries"`
}
type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}
type osvRange struct {
	Events []osvEvent `json:"events"`
}
type osvAffectedDbSpec struct {
	Severity string `json:"severity"`
}
type osvAffected struct {
	Package          osvPackage        `json:"package"`
	Ranges           []osvRange        `json:"ranges"`
	Versions         []string          `json:"versions"`
	DatabaseSpecific osvAffectedDbSpec `json:"database_specific"`
}
type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}
type osvRef struct {
	URL string `json:"url"`
}
type osvVuln struct {
	ID               string        `json:"id"`
	Summary          string        `json:"summary"`
	Details          string        `json:"details"`
	Published        string        `json:"published"`
	Aliases          []string      `json:"aliases"`
	References       []osvRef      `json:"references"`
	Severity         []osvSeverity `json:"severity"`
	Affected         []osvAffected `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}
type osvResult struct {
	Vulns []osvVuln `json:"vulns"`
}
type osvBatchResp struct {
	Results []osvResult `json:"results"`
}

type OSVPackageInput struct{ Name, Eco, Ver string }

type osvAliasQueryReq struct {
	Alias string `json:"alias"`
}

type osvSingleQueryResp struct {
	Vulns []osvVuln `json:"vulns"`
}

func QueryBatch(ctx context.Context, pkgs []OSVPackageInput) ([][]Vuln, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}

	out := make([][]Vuln, len(pkgs))
	missing := make([]int, 0, len(pkgs))

	idx := getOSVIndex()
	if len(idx) > 0 {
		matched := 0
		for i, p := range pkgs {
			res := searchLocalOSV(p.Eco, p.Name, p.Ver)
			if len(res) == 0 {
				// A local index can exist for one ecosystem while another
				// (for example Packagist) is absent. Keep misses for the
				// online fallback instead of returning early for the batch.
				missing = append(missing, i)
				continue
			}
			out[i] = make([]Vuln, len(res))
			for j, v := range res {
				out[i][j] = toVulnForPackage(v, p.Name)
			}
			matched++
		}
		fmt.Printf("[OSV-local] scanned %d pkgs, %d had matches, %d unresolved\n", len(pkgs), matched, len(missing))
	} else {
		for i := range pkgs {
			missing = append(missing, i)
		}
	}

	if len(missing) == 0 {
		return out, nil
	}
	if !onlineOSVEnabled() {
		fmt.Printf("[OSV] online disabled by WOLFEE_ONLINE_OSV_DEPS, skipping API fallback for %d pkgs\n", len(missing))
		return out, nil
	}
	fmt.Printf("[OSV] using API for %d unresolved pkgs\n", len(missing))
	const chunkSize = 500
	for start := 0; start < len(missing); start += chunkSize {
		end := start + chunkSize
		if end > len(missing) {
			end = len(missing)
		}
		indices := missing[start:end]

		ctx2, cancel := context.WithTimeout(ctx, 30*time.Second)
		queries := make([]osvQuery, len(indices))
		for i, index := range indices {
			p := pkgs[index]
			queries[i] = osvQuery{Package: osvPackage{Name: p.Name, Ecosystem: p.Eco}}
			if p.Ver != "" {
				queries[i].Version = p.Ver
			}
		}
		var resp osvBatchResp
		if err := postJSON(ctx2, osvBase+"/querybatch", osvBatchReq{Queries: queries}, &resp); err != nil {
			fmt.Printf("[OSV] API chunk %d-%d error: %v\n", start, end, err)
			cancel()
			continue
		}
		cancel()
		for i, result := range resp.Results {
			if i >= len(indices) {
				break
			}
			index := indices[i]
			out[index] = make([]Vuln, len(result.Vulns))
			for j, v := range result.Vulns {
				out[index][j] = toVulnForPackage(v, pkgs[index].Name)
			}
		}
	}
	return out, nil
}

func ExtractCVEs(vulns []Vuln) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, v := range vulns {
		for _, a := range append([]string{v.ID}, v.Aliases...) {
			if strings.HasPrefix(a, "CVE-") {
				if _, ok := seen[a]; !ok {
					seen[a] = struct{}{}
					out = append(out, a)
				}
			}
		}
	}
	return out
}

func FetchOSVVulnByIDOrAlias(ctx context.Context, id string) *Vuln {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}

	if idx := getOSVIndex(); len(idx) > 0 {
		if osvIDIndex != nil {
			if hit, ok := osvIDIndex[strings.ToUpper(id)]; ok && hit != nil {
				v2 := toVuln(*hit)
				return &v2
			}
		}
		fmt.Printf("[osv-local] miss for %s, trying online lookup\n", id)
	}

	if !onlineOSVEnabled() {
		fmt.Printf("[osv] online disabled by WOLFEE_ONLINE_OSV_DEPS, skipping lookup for %s\n", id)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var direct osvVuln
	if err := fetchJSON(ctx, osvBase+"/vulns/"+id, &direct); err == nil {
		v := toVuln(direct)
		return &v
	}

	var q osvSingleQueryResp
	if err := postJSON(ctx, osvBase+"/query", osvAliasQueryReq{Alias: id}, &q); err != nil {
		fmt.Printf("[osv] alias query failed for %s: %v\n", id, err)
		return nil
	}
	if len(q.Vulns) == 0 {
		fmt.Printf("[osv] alias query empty for %s\n", id)
		return nil
	}
	fmt.Printf("[osv] alias query hit for %s: %d record(s)\n", id, len(q.Vulns))

	needle := strings.ToUpper(id)
	for _, ov := range q.Vulns {
		if strings.EqualFold(ov.ID, needle) {
			v := toVuln(ov)
			return &v
		}
		for _, a := range ov.Aliases {
			if strings.EqualFold(a, needle) {
				v := toVuln(ov)
				return &v
			}
		}
	}
	v := toVuln(q.Vulns[0])
	fmt.Printf("[osv] alias query fallback picked %s for %s\n", v.ID, id)
	return &v
}

func MergeWithOSV(v Vuln, osv *Vuln) Vuln {
	if osv == nil {
		return v
	}
	if v.ID == "" {
		v.ID = osv.ID
	}
	if v.CVE == "" {
		v.CVE = osv.CVE
	}
	if v.Summary == "" {
		v.Summary = osv.Summary
	}
	if v.Details == "" {
		v.Details = osv.Details
	}
	if v.Published == "" {
		v.Published = osv.Published
	}
	if v.Fix == "" {
		v.Fix = osv.Fix
	}
	if v.FixedVersion == "" {
		v.FixedVersion = osv.FixedVersion
	}
	if isUnknownSeverity(v.Severity) && !isUnknownSeverity(osv.Severity) {
		v.Severity = osv.Severity
	}
	v.Aliases = uniqStrings(append(v.Aliases, osv.Aliases...))
	v.Refs = uniqStrings(append(v.Refs, osv.Refs...))
	v.Functions = uniqStrings(append(v.Functions, osv.Functions...))
	v.VersionRanges = uniqStrings(append(v.VersionRanges, osv.VersionRanges...))
	v.AffectedVersions = uniqStrings(append(v.AffectedVersions, osv.AffectedVersions...))
	if v.CVSSScore == 0 && osv.CVSSScore > 0 {
		v.CVSSScore = osv.CVSSScore
		v.CVSSVector = osv.CVSSVector
		v.CVSSVersion = osv.CVSSVersion
	}
	return v
}

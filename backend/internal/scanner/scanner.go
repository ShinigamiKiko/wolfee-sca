package scanner

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"sca-go/internal/modules"
	"sca-go/internal/modules/localdata"
)

func Scan(ctx context.Context, system, pkg, version string) (*modules.ScanResult, error) {
	sys := system

	timingEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv("WOLFEE_SCAN_TIMING")), "true")
	scanStart := time.Now()
	phase := func(name string, start time.Time) {
		if timingEnabled {
			fmt.Printf("[scan-timing] pkg=%s/%s phase=%s took=%s\n", sys, pkg, name, time.Since(start))
		}
	}

	t := time.Now()
	resolvedVer, info, err := modules.ResolveVersion(ctx, sys, pkg, version)
	if err != nil {
		return nil, fmt.Errorf("version resolve: %w", err)
	}
	phase("resolve-version", t)

	t = time.Now()
	deps, err := modules.FetchDependencies(ctx, sys, pkg, resolvedVer)
	if err != nil {
		return nil, fmt.Errorf("dep graph: %w", err)
	}
	phase("fetch-deps", t)
	fmt.Printf("[scanner] %s/%s@%s — %d deps\n", sys, pkg, resolvedVer, len(deps))

	toxicStart := time.Now()
	toxicOut := make([]modules.ToxicResult, len(deps)+1)
	var toxicWG sync.WaitGroup
	toxicWG.Add(len(deps) + 1)
	fmt.Printf("[scanner][toxic] scheduling %d checks\n", len(deps)+1)
	go func() { defer toxicWG.Done(); toxicOut[0] = modules.CheckToxic(ctx, pkg) }()
	for i, d := range deps {
		i, d := i, d
		go func() { defer toxicWG.Done(); toxicOut[i+1] = modules.CheckToxic(ctx, d.Name) }()
	}

	osvEco := modules.SupportedSystems[sys]

	malwareStart := time.Now()
	malwareOut := make([]modules.MalwareResult, len(deps)+1)
	var malwareWG sync.WaitGroup
	malwareWG.Add(len(deps) + 1)
	go func() {
		defer malwareWG.Done()
		malwareOut[0] = modules.CheckMalware(ctx, osvEco, pkg, resolvedVer)
	}()
	for i, d := range deps {
		i, d := i, d
		eco := modules.SupportedSystems[d.System]
		if eco == "" {
			eco = osvEco
		}
		go func() {
			defer malwareWG.Done()
			malwareOut[i+1] = modules.CheckMalware(ctx, eco, d.Name, d.Version)
		}()
	}

	osvInputs := make([]modules.OSVPackageInput, len(deps))
	for i, d := range deps {
		eco := modules.SupportedSystems[d.System]
		if eco == "" {
			eco = osvEco
		}
		osvInputs[i] = modules.OSVPackageInput{Name: d.Name, Eco: eco, Ver: d.Version}
	}

	ghByDep := make([][]*modules.GitHubAdvisory, len(deps))
	ghAdvMap := make(map[string]*modules.GitHubAdvisory)
	var ghMu sync.Mutex

	var (
		osvResults  [][]modules.Vuln
		sonatypeMap map[string][]modules.Vuln
		srcWG       sync.WaitGroup
	)
	srcStart := time.Now()
	hasLocalOSV := len(localdata.PoCIndex()) > 0 || len(localdata.KEVSet()) > 0
	ghFanOut := modules.ExternalDepsEnabled() && !hasLocalOSV
	srcWG.Add(2)
	if ghFanOut {
		srcWG.Add(len(deps))
	}
	go func() { defer srcWG.Done(); osvResults, _ = modules.QueryBatch(ctx, osvInputs) }()
	go func() { defer srcWG.Done(); sonatypeMap = modules.QuerySonatype(ctx, deps) }()
	if ghFanOut {
		for idx, d := range deps {
			idx, d := idx, d
			go func() {
				defer srcWG.Done()
				ghEco := modules.EcosystemToGH(modules.SupportedSystems[d.System])
				if ghEco == "" {
					return
				}
				advs := modules.FetchGitHubAdvisoriesByPackage(ctx, ghEco, d.Name, d.Version)
				if len(advs) == 0 {
					return
				}
				ghByDep[idx] = advs
				ghMu.Lock()
				for _, adv := range advs {
					indexAdvisoryKeys(ghAdvMap, adv)
				}
				ghMu.Unlock()
			}()
		}
	}
	srcWG.Wait()
	phase("osv+sonatype+gh", srcStart)

	mergeStart := time.Now()
	mergedPerDep := make([][]modules.Vuln, len(deps))
	knownVulnDeps := make(map[string]bool, len(deps))
	for i, dep := range deps {
		osv := []modules.Vuln{}
		if i < len(osvResults) && osvResults[i] != nil {
			osv = osvResults[i]
		}
		son := sonatypeMap[modules.BuildPURL(dep)]

		var ghVulns []modules.Vuln
		for _, adv := range ghByDep[i] {
			v := adv.Vuln
			if isUnknown(v.Severity) && adv.CVSS != nil && adv.CVSS.CVSS3 != nil {
				v.Severity = adv.CVSS.CVSS3.Severity
			}
			ghVulns = append(ghVulns, v)
		}

		merged := mergeVulns(osv, son, ghVulns)
		merged = stripMalwareVulns(merged)
		merged = modules.FilterVulnsForVersion(merged, dep.Version)
		mergedPerDep[i] = merged
		if len(merged) > 0 {
			knownVulnDeps[depKey(dep)] = true
		}
	}
	phase("merge", mergeStart)

	vulndbStart := time.Now()
	vulndbMap := modules.QueryVulnDB(ctx, deps, knownVulnDeps)
	ghsaSet := make(map[string]struct{})
	cveSet := make(map[string]struct{})

	for i, dep := range deps {
		vdb := vulndbMap[depKey(dep)]
		if len(vdb) > 0 {
			mergedPerDep[i] = mergeVulns(mergedPerDep[i], vdb)
		}
		mergedPerDep[i] = modules.FilterVulnsForVersion(mergedPerDep[i], dep.Version)
		for _, v := range mergedPerDep[i] {
			if len(v.ID) > 5 && v.ID[:5] == "GHSA-" {
				ghsaSet[v.ID] = struct{}{}
			}
			for _, a := range v.Aliases {
				if len(a) > 5 && a[:5] == "GHSA-" {
					ghsaSet[a] = struct{}{}
				}
			}
		}
		for _, cve := range modules.ExtractCVEs(mergedPerDep[i]) {
			cveSet[cve] = struct{}{}
		}
	}
	phase("vulndb", vulndbStart)

	ghExtraStart := time.Now()
	var extraIDs []string
	for id := range ghsaSet {
		if _, ok := ghAdvMap[id]; !ok {
			extraIDs = append(extraIDs, id)
		}
	}
	if len(extraIDs) > 0 {
		for id, adv := range modules.FetchGitHubAdvisories(ctx, extraIDs) {
			ghAdvMap[id] = adv
			indexAdvisoryKeys(ghAdvMap, adv)
		}
	}
	phase("gh-extras", ghExtraStart)

	enrichStart := time.Now()
	osvEnrichCache := make(map[string]*modules.Vuln)
	for i := range mergedPerDep {
		for j := range mergedPerDep[i] {
			v := mergedPerDep[i][j]
			adv := findGitHubAdvisory(ghAdvMap, v)
			if adv == nil {
				continue
			}
			mergedPerDep[i][j] = modules.MergeWithGitHubAdvisory(v, adv)
			if mergedPerDep[i][j].CVE != "" {
				cveSet[mergedPerDep[i][j].CVE] = struct{}{}
			}
		}
		for j := range mergedPerDep[i] {
			mergedPerDep[i][j] = enrichWithOSV(ctx, mergedPerDep[i][j], osvEnrichCache)
			if mergedPerDep[i][j].CVE != "" {
				cveSet[mergedPerDep[i][j].CVE] = struct{}{}
			}
		}
		mergedPerDep[i] = modules.FilterVulnsForVersion(mergedPerDep[i], deps[i].Version)
	}
	phase("merge+osv-enrich", enrichStart)

	bulkStart := time.Now()
	allCVEs := make([]string, 0, len(cveSet))
	for id := range cveSet {
		allCVEs = append(allCVEs, id)
	}
	fmt.Printf("[scanner] enriching %d CVEs for %s/%s@%s\n", len(allCVEs), sys, pkg, resolvedVer)

	var (
		epssMap  map[string]*modules.EPSSScore
		kevSet   map[string]struct{}
		cvssMap  map[string]*modules.CVSSEntry
		pocMap   map[string][]modules.PoCRepo
		enrichWG sync.WaitGroup
	)
	enrichWG.Add(4)
	go func() { defer enrichWG.Done(); epssMap = modules.FetchEPSS(ctx, allCVEs) }()
	go func() { defer enrichWG.Done(); kevSet, _ = modules.GetCisaKEV(ctx) }()
	go func() { defer enrichWG.Done(); cvssMap = modules.FetchCVSS(ctx, allCVEs) }()
	go func() { defer enrichWG.Done(); pocMap = modules.FetchPoCs(ctx, allCVEs) }()
	enrichWG.Wait()
	phase("bulk-epss-kev-cvss-poc", bulkStart)
	for i := range mergedPerDep {
		for j := range mergedPerDep[i] {
			v := &mergedPerDep[i][j]
			if v.CVE != "" {
				if cvss := cvssMap[v.CVE]; cvss != nil && len(cvss.VersionRanges) > 0 && len(v.VersionRanges) == 0 {
					v.VersionRanges = cvss.VersionRanges
				}
			}
		}
		mergedPerDep[i] = modules.FilterVulnsForVersion(mergedPerDep[i], deps[i].Version)
	}

	toxicWaitStart := time.Now()
	toxicWG.Wait()
	phase("toxic-wait", toxicWaitStart)
	phase("toxic-total", toxicStart)
	toxicHits := 0
	for _, t := range toxicOut {
		if t.Found {
			toxicHits++
		}
	}
	fmt.Printf("[scanner][toxic] completed: %d/%d hit(s)\n", toxicHits, len(toxicOut))

	malwareWG.Wait()
	phase("malware-total", malwareStart)
	malwareHits := 0
	for _, m := range malwareOut {
		if m.Found {
			malwareHits++
		}
	}
	fmt.Printf("[scanner][malware] completed: %d/%d hit(s)\n", malwareHits, len(malwareOut))

	assemblyStart := time.Now()
	finalDeps := make([]modules.ScannedDep, len(deps))
	for i, dep := range deps {
		enriched := make([]modules.EnrichedVuln, len(mergedPerDep[i]))
		for j, v := range mergedPerDep[i] {
			ev := modules.EnrichedVuln{Vuln: v}
			adv := findGitHubAdvisory(ghAdvMap, v)
			if v.CVE != "" {
				ev.EPSS = epssMap[v.CVE]
				ev.CVSS = cvssMap[v.CVE]
				_, ev.InKEV = kevSet[v.CVE]
				if pocs, ok := pocMap[v.CVE]; ok {
					ev.PoCs = pocs
				} else {
					ev.PoCs = []modules.PoCRepo{}
				}
			}
			if isUnknown(ev.Severity) && ev.CVSS != nil {
				if ev.CVSS.CVSS3 != nil && ev.CVSS.CVSS3.Severity != "" {
					ev.Severity = ev.CVSS.CVSS3.Severity
				} else if ev.CVSS.CVSS3 != nil && ev.CVSS.CVSS3.Score >= 9.0 {
					ev.Severity = "CRITICAL"
				} else if ev.CVSS.CVSS3 != nil && ev.CVSS.CVSS3.Score >= 7.0 {
					ev.Severity = "HIGH"
				} else if ev.CVSS.CVSS3 != nil && ev.CVSS.CVSS3.Score >= 4.0 {
					ev.Severity = "MEDIUM"
				} else if ev.CVSS.CVSS3 != nil && ev.CVSS.CVSS3.Score > 0 {
					ev.Severity = "LOW"
				} else if ev.CVSS.CVSS2 != nil && ev.CVSS.CVSS2.Severity != "" {
					ev.Severity = ev.CVSS.CVSS2.Severity
				} else if ev.CVSS.CVSS2 != nil && ev.CVSS.CVSS2.Score >= 7.0 {
					ev.Severity = "HIGH"
				} else if ev.CVSS.CVSS2 != nil && ev.CVSS.CVSS2.Score >= 4.0 {
					ev.Severity = "MEDIUM"
				} else if ev.CVSS.CVSS2 != nil && ev.CVSS.CVSS2.Score > 0 {
					ev.Severity = "LOW"
				}
			}
			if adv != nil {
				if ev.EPSS == nil && adv.EPSS != nil {
					ev.EPSS = adv.EPSS
				}
				if ev.CVSS == nil && adv.CVSS != nil {
					ev.CVSS = adv.CVSS
				}
				if isUnknown(ev.Severity) && !isUnknown(adv.Vuln.Severity) {
					ev.Severity = adv.Vuln.Severity
				}
			}
			promoteGitHubMalwareAdvisory(&ev, adv)
			promoteMalwareAliases(&ev)
			enriched[j] = ev
		}
		if len(enriched) > 0 {
			for _, ev := range enriched {
				nvdSev := ""
				if ev.CVSS != nil && ev.CVSS.CVSS3 != nil {
					nvdSev = fmt.Sprintf("nvd3=%.1f/%s", ev.CVSS.CVSS3.Score, ev.CVSS.CVSS3.Severity)
				} else if ev.CVSS != nil && ev.CVSS.CVSS2 != nil {
					nvdSev = fmt.Sprintf("nvd2=%.1f/%s", ev.CVSS.CVSS2.Score, ev.CVSS.CVSS2.Severity)
				}
				fmt.Printf("[scanner][sev] pkg=%s/%s cve=%s sev=%s %s\n", sys, dep.Name, ev.CVE, ev.Severity, nvdSev)
			}
		}
		counts := countSev(enriched)
		finalDeps[i] = modules.ScannedDep{
			Dependency:  dep,
			Toxic:       toxicOut[i+1],
			Malware:     malwareOut[i+1],
			TopSeverity: topSeverity(counts),
			VulnCount:   len(enriched),
			Counts:      counts,
			Vulns:       enriched,
		}
	}

	summary := modules.ScanSummary{TotalDeps: len(finalDeps)}
	if toxicOut[0].Found {
		summary.Toxic++
	}
	if malwareOut[0].Found {
		summary.Malware++
	}
	for _, d := range finalDeps {
		if d.Relation == "DIRECT" {
			summary.DirectDeps++
		}
		if d.VulnCount > 0 {
			summary.WithVulns++
		}
		if d.Toxic.Found {
			summary.Toxic++
		}
		if d.Malware.Found {
			summary.Malware++
		}
		summary.CRITICAL += d.Counts.CRITICAL
		summary.HIGH += d.Counts.HIGH
		summary.MEDIUM += d.Counts.MEDIUM
		summary.LOW += d.Counts.LOW
	}
	phase("assembly", assemblyStart)
	phase("TOTAL", scanStart)

	return &modules.ScanResult{
		Package: pkg, System: sys,
		RequestedVersion: version, ResolvedVersion: resolvedVer,
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
		Toxic:     toxicOut[0], Malware: malwareOut[0],
		Info: info, Summary: summary, Deps: finalDeps,
	}, nil
}

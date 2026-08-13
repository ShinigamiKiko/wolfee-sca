package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"sca-go/internal/domain"
)

// jobBOMComponentVuln is a finding already computed by the tool that produced
// the document — wolfee-cli writes these, and so does any scanner that enriches
// its SBOM. Everything past the first four fields used to be discarded.
type jobBOMComponentVuln struct {
	ID             string   `json:"id"`
	CVE            string   `json:"cve"`
	Aliases        []string `json:"aliases"`
	Title          string   `json:"title"`
	Summary        string   `json:"summary"`
	Description    string   `json:"description"`
	Severity       string   `json:"severity"`
	CVSS           float64  `json:"cvss"`
	CVSSVector     string   `json:"cvssVector"`
	Published      string   `json:"published"`
	Fixed          []string `json:"fixed"`
	Reference      string   `json:"reference"`
	InKEV          bool     `json:"inKev"`
	EPSS           float64  `json:"epss"`
	EPSSPercentile float64  `json:"epssPercentile"`
	PoCs           []string `json:"pocs"`
	Reachable      string   `json:"reachable"`
	CallSite       string   `json:"callSite"`
	CallLine       string   `json:"callLine"`
}

// jobBOMDocumentVuln is the CycloneDX 1.4+ shape, used by trivy, grype and
// anything else that writes a standards-compliant enriched SBOM.
type jobBOMDocumentVuln struct {
	ID     string `json:"id"`
	Source struct {
		Name string `json:"name"`
	} `json:"source"`
	Ratings []struct {
		Score    float64 `json:"score"`
		Severity string  `json:"severity"`
		Method   string  `json:"method"`
		Vector   string  `json:"vector"`
	} `json:"ratings"`
	Description string `json:"description"`
	Detail      string `json:"detail"`
	Published   string `json:"published"`
	Advisories  []struct {
		URL string `json:"url"`
	} `json:"advisories"`
	Affects []struct {
		Ref string `json:"ref"`
	} `json:"affects"`
}

type jobBOMDocument struct {
	// Generator names the tool that produced the document. wolfee-cli sets it,
	// which is the cheapest signal that the findings inside are authoritative.
	Generator  string `json:"generator"`
	Components []struct {
		Name         string   `json:"name"`
		Version      string   `json:"version"`
		Purl         string   `json:"purl"`
		BomRef       string   `json:"bom-ref"`
		Scope        string   `json:"scope"`
		Reachable    string   `json:"reachable"`
		ImportSite   string   `json:"importSite"`
		ImportLine   string   `json:"importLine"`
		PkgUsage     string   `json:"packageUsage"`
		Occurrences  []string `json:"occurrences"`
		IntroducedBy string   `json:"introducedBy"`
		Malware      struct {
			Found     bool   `json:"found"`
			ID        string `json:"id"`
			Summary   string `json:"summary"`
			Reference string `json:"reference"`
			Sources   []struct {
				Name string `json:"name"`
				ID   string `json:"id"`
				URL  string `json:"url"`
			} `json:"sources"`
			Mismatch string `json:"discrepancy"`
		} `json:"malware"`
		Toxic struct {
			Found       bool     `json:"found"`
			ProblemType string   `json:"problemType"`
			LegacyType  string   `json:"problem_type"`
			Description string   `json:"description"`
			CommitLink  string   `json:"commitLink"`
			LegacyLink  string   `json:"commit_link"`
			Categories  []string `json:"categories"`
			Notes       []string `json:"notes"`
		} `json:"toxic"`
		Vulnerabilities []jobBOMComponentVuln `json:"vulnerabilities"`
	} `json:"components"`
	Vulnerabilities []jobBOMDocumentVuln `json:"vulnerabilities"`
	Dependencies    []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
	Metadata struct {
		Component *struct {
			BomRef string `json:"bom-ref"`
		} `json:"component"`
	} `json:"metadata"`
	Document struct {
		Metadata struct {
			Component *struct {
				BomRef string `json:"bom-ref"`
			} `json:"component"`
		} `json:"metadata"`
	} `json:"document"`
}

type scanOutcome struct {
	result  ScanResult
	scanErr error
	preMeta domain.GateResult
}

type jobMetrics struct {
	totalComp, parsedComp, skippedComp, unknownComp int
	systemComp                                      int
	scanFailedComp                                  int
	hadScanErrors                                   bool
	newF, fixedF, unchangedF                        int
	directCount, transitiveCount                    int
	sevCounts                                       map[string]int
	scanMode                                        string
}

func parseJobBOMDocument(raw []byte) (jobBOMDocument, error) {
	var fullDoc jobBOMDocument
	if err := json.Unmarshal(raw, &fullDoc); err != nil {
		return jobBOMDocument{}, err
	}
	return fullDoc, nil
}

func (s *Service) loadProjectRulesConfig(ctx context.Context, projectUUID string) (domain.RulesConfig, error) {
	cfg, err := s.stores.Rules.GetForProject(ctx, projectUUID)
	if err != nil {
		return s.stores.Rules.Get(ctx)
	}
	return cfg, nil
}

func buildRelationMap(fullDoc jobBOMDocument) map[string]string {
	relationMap := make(map[string]string)
	if len(fullDoc.Dependencies) == 0 {
		return relationMap
	}
	rootRef := ""
	if fullDoc.Metadata.Component != nil {
		rootRef = fullDoc.Metadata.Component.BomRef
	} else if fullDoc.Document.Metadata.Component != nil {
		rootRef = fullDoc.Document.Metadata.Component.BomRef
	}
	depMap := make(map[string][]string)
	for _, d := range fullDoc.Dependencies {
		depMap[d.Ref] = d.DependsOn
	}
	directRefs := make(map[string]bool)
	if rootRef != "" {
		for _, ref := range depMap[rootRef] {
			directRefs[ref] = true
		}
	}
	if len(directRefs) == 0 {
		allChildren := make(map[string]bool)
		for _, deps := range depMap {
			for _, d := range deps {
				allChildren[d] = true
			}
		}
		for _, c := range fullDoc.Components {
			ref := c.BomRef
			if ref == "" || ref == rootRef {
				continue
			}
			if !allChildren[ref] {
				directRefs[ref] = true
			}
		}
	}
	for ref := range directRefs {
		relationMap[ref] = "direct"
	}
	queue := make([]string, 0, len(directRefs))
	seen := make(map[string]bool)
	for ref := range directRefs {
		queue = append(queue, ref)
		seen[ref] = true
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range depMap[cur] {
			if _, ok := relationMap[child]; !ok {
				relationMap[child] = "transitive"
			}
			if !seen[child] {
				seen[child] = true
				queue = append(queue, child)
			}
		}
	}
	return relationMap
}

func (s *Service) loadPreviousFindingsByKey(ctx context.Context, job *domain.Job) (map[string]domain.Finding, error) {
	prevFindingsByKey := make(map[string]domain.Finding)
	if job.PreviousBOMUUID != "" {
		prevFindings, err := s.stores.Findings.ListByBOM(ctx, job.PreviousBOMUUID)
		if err != nil {
			return nil, fmt.Errorf("load previous findings bom=%s: %w", job.PreviousBOMUUID, err)
		}
		for _, pf := range prevFindings {
			prevFindingsByKey[findingIdentityKey(pf)] = pf
		}
	}
	if job.PreviousBOMUUID == job.BOMUUID {
		if err := s.stores.Findings.DeleteByBOM(ctx, job.BOMUUID); err != nil {
			return nil, fmt.Errorf("delete findings for rescan bom=%s: %w", job.BOMUUID, err)
		}
		if err := s.stores.Components.DeleteByBOM(ctx, job.BOMUUID); err != nil {
			return nil, fmt.Errorf("delete components for rescan bom=%s: %w", job.BOMUUID, err)
		}
		if s.stores.Edges != nil {
			if err := s.stores.Edges.DeleteByBOM(ctx, job.BOMUUID); err != nil {
				return nil, fmt.Errorf("delete edges for rescan bom=%s: %w", job.BOMUUID, err)
			}
		}
	}
	return prevFindingsByKey, nil
}

func (s *Service) runPreScanPhase(ctx context.Context, job *domain.Job, fullDoc jobBOMDocument, cfg domain.RulesConfig) []scanOutcome {
	scanCache := make([]scanOutcome, len(fullDoc.Components))
	dedup := make(map[string][]int, len(fullDoc.Components))
	trustDocument := documentCarriesFindings(fullDoc)
	for i, c := range fullDoc.Components {
		system, name, version, ok := parsePurl(c.Purl)
		if !ok || system == "UNKNOWN" {
			continue
		}
		preMeta := s.rules.EvaluatePreScan(name, cfg)
		scanCache[i].preMeta = preMeta
		if preMeta.ScanSkipped {
			continue
		}
		if trustDocument {
			// The document already carries findings; scanning again would only
			// replace them with a weaker engine's opinion.
			continue
		}
		key := system + "|" + name + "|" + version
		dedup[key] = append(dedup[key], i)
	}

	if trustDocument {
		generator := strings.TrimSpace(fullDoc.Generator)
		if generator == "" {
			generator = "the uploaded document"
		}
		fmt.Printf("[worker] job=%s trusting findings from %s — component scan skipped\n", job.UUID, generator)
		if err := s.updateJobStatusLogged(ctx, job.UUID, domain.JobProcessing, ""); err != nil {
			fmt.Printf("[worker] status update failed job=%s err=%v\n", job.UUID, err)
		}
		return scanCache
	}

	scanConcurrency := 8
	hasNVD := os.Getenv("NVD_API_KEY") != ""
	hasGH := os.Getenv("GITHUB_TOKEN") != ""
	depsExternal := func() bool {
		for _, name := range []string{"WOLFEE_DEPS_EXTERNAL", "WOLFEE_ONLINE_OSV_DEPS"} {
			v := strings.TrimSpace(os.Getenv(name))
			if v == "" {
				continue
			}
			if v == "true" || v == "1" || strings.EqualFold(v, "true") {
				return true
			}
		}
		return false
	}()
	switch {
	case !depsExternal:
		scanConcurrency = 32
	case hasNVD && hasGH:
		scanConcurrency = 64
	case hasNVD || hasGH:
		scanConcurrency = 32
	}
	if scanConcurrency > len(dedup) && len(dedup) > 0 {
		scanConcurrency = len(dedup)
	}
	if scanConcurrency < 1 {
		scanConcurrency = 1
	}

	if err := s.updateJobStatusLogged(ctx, job.UUID, domain.JobProcessing, ""); err != nil {
		fmt.Printf("[worker] status update failed job=%s err=%v\n", job.UUID, err)
	}

	sem := make(chan struct{}, scanConcurrency)
	var preWG sync.WaitGroup
	for key, indices := range dedup {
		parts := strings.SplitN(key, "|", 3)
		if len(parts) != 3 {
			continue
		}
		sys, nm, ver := parts[0], parts[1], parts[2]
		leader := indices[0]
		others := indices[1:]

		preWG.Add(1)
		go func(leaderIdx int, sys, nm, ver string, followers []int) {
			defer preWG.Done()
			defer func() {
				if rec := recover(); rec != nil {
					perr := fmt.Errorf("scan panic for %s@%s: %v", nm, ver, rec)
					fmt.Printf("[worker] scan PANIC job=%s idx=%d/%d pkg=%s@%s err=%v\n", job.UUID, leaderIdx+1, len(fullDoc.Components), nm, ver, rec)
					scanCache[leaderIdx].result = ScanResult{}
					scanCache[leaderIdx].scanErr = perr
					for _, f := range followers {
						scanCache[f].result = ScanResult{}
						scanCache[f].scanErr = perr
					}
				}
			}()
			fmt.Printf("[worker] scan goroutine enter job=%s idx=%d/%d pkg=%s@%s system=%s\n", job.UUID, leaderIdx+1, len(fullDoc.Components), nm, ver, sys)
			defer fmt.Printf("[worker] scan goroutine exit job=%s idx=%d/%d pkg=%s@%s system=%s\n", job.UUID, leaderIdx+1, len(fullDoc.Components), nm, ver, sys)
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			fmt.Printf("[worker] scan start job=%s idx=%d/%d pkg=%s@%s system=%s\n", job.UUID, leaderIdx+1, len(fullDoc.Components), nm, ver, sys)
			scanCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			res, err := s.scanner.Scan(scanCtx, sys, nm, ver)
			scanCache[leaderIdx].result = res
			scanCache[leaderIdx].scanErr = err
			fmt.Printf("[worker] scan done job=%s idx=%d/%d pkg=%s@%s err=%v vulns=%d deps=%d\n", job.UUID, leaderIdx+1, len(fullDoc.Components), nm, ver, err, len(res.Vulnerabilities), len(res.Deps))
			for _, f := range followers {
				cp := res
				cp.Vulnerabilities = append([]domain.Vulnerability(nil), res.Vulnerabilities...)
				cp.MalwareSources = append([]string(nil), res.MalwareSources...)
				cp.Licenses = append([]string(nil), res.Licenses...)
				cp.Deps = append([]ScannedDepInfo(nil), res.Deps...)
				scanCache[f].result = cp
				scanCache[f].scanErr = err
			}
		}(leader, sys, nm, ver, others)
	}
	preWG.Wait()

	skippedByFilter := len(fullDoc.Components) - len(dedup)
	for _, indices := range dedup {
		skippedByFilter -= len(indices) - 1
	}
	fmt.Printf("[worker] phase1: total=%d scanned_unique=%d filtered_out=%d concurrency=%d\n", len(fullDoc.Components), len(dedup), skippedByFilter, scanConcurrency)
	return scanCache
}

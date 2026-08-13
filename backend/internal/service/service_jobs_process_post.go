package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sca-go/internal/domain"
)

func (s *Service) buildPostScanArtifacts(
	ctx context.Context,
	job *domain.Job,
	fullDoc jobBOMDocument,
	cfg domain.RulesConfig,
	relationMap map[string]string,
	scanCache []scanOutcome,
	prevFindingsByKey map[string]domain.Finding,
) ([]domain.Component, []domain.Finding, []domain.ComponentEdge, jobMetrics) {
	components := make([]domain.Component, 0, len(fullDoc.Components))
	findings := make([]domain.Finding, 0, len(fullDoc.Components))
	m := jobMetrics{sevCounts: map[string]int{}}

	// When the uploaded document already carries findings they are the truth;
	// the scanner never ran, so the vulnerabilities come from the document and
	// only the exploitability signals are filled in locally.
	trustDocument := documentCarriesFindings(fullDoc)
	var sbomVulns [][]domain.Vulnerability
	if trustDocument {
		sbomVulns = sbomVulnsByComponent(fullDoc)
		s.enrichSBOMVulns(ctx, sbomVulns)
		m.scanMode = "sbom"
	} else {
		m.scanMode = "scanner"
	}

	for i, c := range fullDoc.Components {
		m.totalComp++
		system, name, version, ok := parsePurl(c.Purl)
		if !ok {
			name = c.Name
			version = c.Version
			system = "UNKNOWN"
		}
		relation := relationMap[c.BomRef]
		if relation == "" {
			if c.Scope == "required" {
				relation = "direct"
			} else {
				relation = "transitive"
			}
		}
		if relation == "direct" {
			m.directCount++
		} else {
			m.transitiveCount++
		}
		comp := domain.Component{UUID: newUUID(), ProjectUUID: job.ProjectUUID, BOMUUID: job.BOMUUID, Purl: c.Purl, BomRef: c.BomRef, Name: name, Version: version, System: system, Relation: relation}
		comp.Reachable, comp.ImportSite, comp.ImportLine = c.Reachable, c.ImportSite, c.ImportLine
		comp.PackageUsage = c.PkgUsage
		comp.Occurrences, comp.IntroducedBy = c.Occurrences, c.IntroducedBy
		if system == "UNKNOWN" {
			m.unknownComp++
			if isOSPackagePurl(c.Purl) {
				m.systemComp++
			}
			components = append(components, comp)
			continue
		}
		preMeta := scanCache[i].preMeta
		if preMeta.ScanSkipped {
			m.skippedComp++
			components = append(components, comp)
			continue
		}
		result, scanErr := scanCache[i].result, scanCache[i].scanErr
		if scanErr != nil && !trustDocument {
			m.scanFailedComp++
			m.hadScanErrors = true
			components = append(components, comp)
			continue
		}
		m.parsedComp++
		componentVulns := result.Vulnerabilities
		if trustDocument {
			componentVulns = sbomVulns[i]
			comp.IsToxic, comp.ToxicType = c.Toxic.Found, c.Toxic.ProblemType
			comp.ToxicDesc, comp.ToxicCommit = c.Toxic.Description, c.Toxic.CommitLink
			if comp.ToxicType == "" {
				comp.ToxicType = c.Toxic.LegacyType
			}
			if comp.ToxicType == "" {
				comp.ToxicType = strings.Join(c.Toxic.Categories, ", ")
			}
			if comp.ToxicDesc == "" {
				comp.ToxicDesc = strings.Join(c.Toxic.Notes, "; ")
			}
			if comp.ToxicCommit == "" {
				comp.ToxicCommit = c.Toxic.LegacyLink
			}
			comp.IsMalware, comp.MalwareID = c.Malware.Found, c.Malware.ID
			comp.MalwareSummary, comp.MalwareRef = c.Malware.Summary, c.Malware.Reference
			comp.MalwareMismatch = c.Malware.Mismatch
			for _, source := range c.Malware.Sources {
				value := source.URL
				if value == "" {
					value = source.ID
				}
				if value == "" {
					value = source.Name
				}
				if value != "" {
					comp.MalwareSources = append(comp.MalwareSources, value)
				}
			}
		} else {
			comp.ResolvedVersion, comp.IsToxic, comp.ToxicType, comp.ToxicDesc, comp.ToxicCommit = result.ResolvedVersion, result.Toxic, result.ToxicType, result.ToxicDesc, result.ToxicCommit
			comp.IsMalware, comp.MalwareID, comp.MalwareRef = result.Malware, result.MalwareID, result.MalwareRef
			comp.MalwareSummary, comp.MalwareSources, comp.MalwareMismatch = result.MalwareSummary, result.MalwareSources, result.MalwareMismatch
			comp.IsDeprecated, comp.Licenses = result.IsDeprecated, result.Licenses
		}

		deduped := deduplicateVulns(componentVulns)
		vulnsForGate := deduped
		if cfg.Thresholds.OnlyDirectDeps && relation != "direct" {
			vulnsForGate = nil
		}
		toxicFlag, malwareFlag := result.Toxic, result.Malware
		if trustDocument {
			toxicFlag, malwareFlag = c.Toxic.Found, c.Malware.Found
		}
		gate := s.rules.EvaluatePostScan(vulnsForGate, toxicFlag, malwareFlag, cfg, preMeta)

		reachByVuln := make(map[string][3]string, len(c.Vulnerabilities))
		for _, sv := range c.Vulnerabilities {
			info := [3]string{sv.Reachable, sv.CallSite, sv.CallLine}
			if k := strings.ToUpper(strings.TrimSpace(sv.CVE)); k != "" {
				reachByVuln[k] = info
			}
			if k := strings.ToUpper(strings.TrimSpace(sv.ID)); k != "" {
				reachByVuln[k] = info
			}
			for _, alias := range sv.Aliases {
				if k := strings.ToUpper(strings.TrimSpace(alias)); k != "" {
					reachByVuln[k] = info
				}
			}
		}

		for _, vuln := range deduped {
			fixVer, fixAvail := vuln.FixedVersion, vuln.FixedVersion != ""
			comp.FixedVersion = firstNonEmpty(comp.FixedVersion, fixVer)
			comp.FixAvailable = comp.FixAvailable || fixAvail
			vuln.FixedVersion, vuln.FixAvailable = fixVer, fixAvail

			findingName, findingVer, findingPurl := name, version, c.Purl
			findingRelation, findingCompUUID := relation, comp.UUID
			if vuln.AffectsPkg != "" && vuln.AffectsPkg != name {
				findingName = vuln.AffectsPkg
				if vuln.AffectsVer != "" {
					findingVer = vuln.AffectsVer
				}
				findingPurl, findingRelation, findingCompUUID = "", "transitive", ""
			}
			if findingPurl == "" {
				findingPurl = findingName + "@" + findingVer
			}
			current := domain.Finding{ProjectUUID: job.ProjectUUID, BOMUUID: job.BOMUUID, ComponentUUID: findingCompUUID, ComponentName: findingName, ComponentVersion: findingVer, ComponentPurl: findingPurl, ComponentRelation: findingRelation, Vulnerability: vuln}
			if info, ok := reachByVuln[strings.ToUpper(vuln.CVE)]; ok && vuln.CVE != "" {
				current.VulnReachable, current.CallSite, current.CallLine = info[0], info[1], info[2]
			} else if info, ok := reachByVuln[strings.ToUpper(vuln.ID)]; ok && vuln.ID != "" {
				current.VulnReachable, current.CallSite, current.CallLine = info[0], info[1], info[2]
			}
			deltaKey := findingIdentityKey(current)
			delta := domain.DeltaNew
			if _, exists := prevFindingsByKey[deltaKey]; exists {
				delta = domain.DeltaUnchanged
				m.unchangedF++
			} else {
				m.newF++
			}

			findingGate := gate
			if cfg.Thresholds.OnlyNewFindings && delta == domain.DeltaUnchanged {
				findingGate.Gate, findingGate.FinalAction, findingGate.Pipeline = "pass", "allow", "passed"
			}
			if cfg.Thresholds.OnlyWithFix && !fixAvail {
				findingGate.Gate, findingGate.FinalAction, findingGate.Pipeline = "pass", "allow", "passed"
			}
			m.sevCounts[strings.ToUpper(vuln.Severity)]++
			current.UUID, current.Delta, current.Gate = newUUID(), delta, findingGate.Gate
			current.PolicyAction, current.PolicyWhy = findingGate.FinalAction, findingGate.Why
			current.AnalysisState, current.FoundAt = "NOT_SET", time.Now().UTC()
			if current.Delta == domain.DeltaUnchanged {
				if prev, ok := prevFindingsByKey[findingIdentityKey(current)]; ok {
					current.AnalysisState, current.AnalysisComment, current.AnalysisBy, current.AnalysisAt, current.Suppressed = prev.AnalysisState, prev.AnalysisComment, prev.AnalysisBy, prev.AnalysisAt, prev.Suppressed
				}
			}
			if !current.Suppressed {
				vulnCanon := canonicalVulnID(current.Vulnerability)
				vulnAliases := append([]string{vulnCanon, current.Vulnerability.CVE, current.Vulnerability.GHSA, current.Vulnerability.ID}, current.Vulnerability.Aliases...)
				vulnSet := map[string]bool{}
				for _, a := range vulnAliases {
					if a = strings.TrimSpace(a); a != "" {
						vulnSet[strings.ToUpper(a)] = true
					}
				}
				for _, ig := range cfg.Ignores {
					vid := strings.TrimSpace(ig.VulnID)
					if vid == "" || ignoreExpired(ig) {
						continue
					}
					if vulnSet[strings.ToUpper(vid)] {
						current.Suppressed = true
						current.Gate = "pass"
						current.PolicyAction = ig.Action
						current.PolicyWhy = "triaged: " + ig.Note
						break
					}
				}
			}
			// A finding suppressed in an earlier scan carries its analysis
			// state forward but used to keep the freshly computed blocking
			// verdict, so an accepted CVE started failing the pipeline again on
			// the next upload. Suppression always wins over the gate.
			if current.Suppressed && strings.EqualFold(current.Gate, "block") {
				current.Gate = "pass"
				if current.PolicyAction == "" || strings.EqualFold(current.PolicyAction, "block") {
					current.PolicyAction = "ignore"
				}
				if current.PolicyWhy == "" {
					current.PolicyWhy = "suppressed by triage"
				}
			}
			findings = append(findings, current)
		}
		components = append(components, comp)
		if (i+1)%10 == 0 {
			fmt.Printf("[worker] progress job=%s processed=%d/%d findings=%d comps=%d\n", job.UUID, i+1, len(fullDoc.Components), len(findings), len(components))
			if err := s.updateJobStatusLogged(ctx, job.UUID, domain.JobProcessing, ""); err != nil {
				fmt.Printf("[worker] status update failed job=%s err=%v\n", job.UUID, err)
			}
		}
	}

	components, findings, edges := s.buildComponentEdgesAndRelinkFindings(job, fullDoc, scanCache, components, findings)
	return components, findings, edges, m
}

func (s *Service) buildComponentEdgesAndRelinkFindings(job *domain.Job, fullDoc jobBOMDocument, scanCache []scanOutcome, components []domain.Component, findings []domain.Finding) ([]domain.Component, []domain.Finding, []domain.ComponentEdge) {
	type pkgKey = string
	mkKey := func(name, ver string) pkgKey { return name + "@" + ver }
	parentsByKey := make(map[pkgKey]map[string]struct{})
	metaByKey := make(map[pkgKey]struct{ name, ver, sys, purl string })

	for i := range scanCache {
		if scanCache[i].scanErr != nil {
			continue
		}
		parentSystem := "UNKNOWN"
		if i < len(fullDoc.Components) {
			if sys, _, _, ok := parsePurl(fullDoc.Components[i].Purl); ok {
				parentSystem = sys
			}
		}
		for _, d := range scanCache[i].result.Deps {
			if d.Name == "" {
				continue
			}
			key := mkKey(d.Name, d.Version)
			if _, ok := metaByKey[key]; !ok {
				// The ecosystem comes from the dependency's own purl, falling
				// back to the component the scan started from. Defaulting to NPM
				// mislabelled every Maven, PyPI or composer dependency resolved
				// beyond the SBOM, and the wrong label shows up in the UI.
				sys, purl := parentSystem, d.Purl
				if parsed, _, _, ok := parsePurl(d.Purl); ok {
					sys = parsed
				}
				if purl == "" && sys == "NPM" {
					purl = "pkg:npm/" + strings.ReplaceAll(strings.ReplaceAll(d.Name, "@", "%40"), "/", "%2F") + "@" + d.Version
				}
				metaByKey[key] = struct{ name, ver, sys, purl string }{d.Name, d.Version, sys, purl}
			}
			if len(d.Parents) == 0 {
				continue
			}
			if parentsByKey[key] == nil {
				parentsByKey[key] = make(map[string]struct{})
			}
			for _, p := range d.Parents {
				parentsByKey[key][p] = struct{}{}
			}
		}
	}

	existingByKey := make(map[pkgKey]int, len(components))
	for i := range components {
		existingByKey[mkKey(components[i].Name, components[i].Version)] = i
	}
	for key, idx := range existingByKey {
		if ps, ok := parentsByKey[key]; ok {
			out := make([]string, 0, len(ps))
			for p := range ps {
				out = append(out, p)
			}
			components[idx].Parents = out
		}
	}
	for key, meta := range metaByKey {
		if _, exists := existingByKey[key]; exists {
			continue
		}
		parents := []string{}
		if ps, ok := parentsByKey[key]; ok {
			for p := range ps {
				parents = append(parents, p)
			}
		}
		components = append(components, domain.Component{UUID: newUUID(), ProjectUUID: job.ProjectUUID, BOMUUID: job.BOMUUID, Name: meta.name, Version: meta.ver, Purl: meta.purl, System: meta.sys, Relation: "transitive", Parents: parents, Licenses: []string{}})
	}

	compByKey := make(map[string]string, len(components))
	for _, c := range components {
		compByKey[c.Name+"@"+c.Version] = c.UUID
	}
	for i := range findings {
		if findings[i].ComponentUUID != "" {
			continue
		}
		key := findings[i].ComponentName + "@" + findings[i].ComponentVersion
		if uuid, ok := compByKey[key]; ok {
			findings[i].ComponentUUID = uuid
			continue
		}
		// Findings relinked to a package that is not in the SBOM still deserve
		// their real ecosystem; "NPM" was a placeholder that reached the UI.
		compSystem := "UNKNOWN"
		if sys, _, _, ok := parsePurl(findings[i].ComponentPurl); ok {
			compSystem = sys
		}
		newComp := domain.Component{UUID: newUUID(), ProjectUUID: job.ProjectUUID, BOMUUID: job.BOMUUID, Name: findings[i].ComponentName, Version: findings[i].ComponentVersion, System: compSystem, Relation: "transitive", Licenses: []string{}}
		components = append(components, newComp)
		compByKey[key] = newComp.UUID
		findings[i].ComponentUUID = newComp.UUID
	}

	var edges []domain.ComponentEdge
	compByBomRef := make(map[string]domain.Component, len(components))
	for _, c := range components {
		if c.BomRef != "" {
			compByBomRef[c.BomRef] = c
		}
		if c.Purl != "" {
			compByBomRef[c.Purl] = c
		}
	}
	resolvePurl := func(ref string) string {
		if c, ok := compByBomRef[ref]; ok && c.Purl != "" {
			return c.Purl
		}
		return ref
	}
	for _, d := range fullDoc.Dependencies {
		parentPurl := resolvePurl(d.Ref)
		for _, childRef := range d.DependsOn {
			childPurl := resolvePurl(childRef)
			if parentPurl == "" || childPurl == "" || parentPurl == childPurl {
				continue
			}
			edges = append(edges, domain.ComponentEdge{ProjectUUID: job.ProjectUUID, BOMUUID: job.BOMUUID, ParentPurl: parentPurl, ChildPurl: childPurl, Source: "sbom"})
		}
	}
	for _, c := range components {
		if c.Purl == "" || len(c.Parents) == 0 {
			continue
		}
		for _, parentPurl := range c.Parents {
			if parentPurl == "" || parentPurl == c.Purl {
				continue
			}
			edges = append(edges, domain.ComponentEdge{ProjectUUID: job.ProjectUUID, BOMUUID: job.BOMUUID, ParentPurl: parentPurl, ChildPurl: c.Purl, Source: "scanner"})
		}
	}
	return components, findings, edges
}

package service

import (
	"context"
	"fmt"
	"time"

	"sca-go/internal/domain"
)

func (s *Service) runGrypePostFinalize(projectUUID, bomUUID, jobUUID string, rawSBOM []byte) {
	fmt.Printf("[worker][grype] async task queued job=%s bom=%s project=%s sbom_bytes=%d\n", jobUUID, bomUUID, projectUUID, len(rawSBOM))
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		ctx, cancel := context.WithTimeout(s.backgroundContext(), 10*time.Minute)
		defer cancel()

		start := time.Now()
		fmt.Printf("[worker][grype] async start project=%s bom=%s raw_len=%d\n", projectUUID, bomUUID, len(rawSBOM))
		grypeAdds, rawMatches, err := runGrypeOnSBOM(ctx, bomUUID, rawSBOM)
		if err != nil {
			fmt.Printf("[worker][grype] failed bom=%s err=%v\n", bomUUID, err)
			return
		}
		fmt.Printf("[worker][grype] exec done bom=%s matches=%d raw=%d err=%v\n", bomUUID, len(grypeAdds), rawMatches, err)
		if len(grypeAdds) == 0 {
			fmt.Printf("[worker][grype] no matches bom=%s (%s)\n", bomUUID, time.Since(start).Round(time.Millisecond))
			return
		}

		existing, err := s.stores.Findings.ListByBOM(ctx, bomUUID)
		if err != nil {
			fmt.Printf("[worker][grype] list findings failed bom=%s: %v\n", bomUUID, err)
			return
		}
		components, err := s.stores.Components.ListByProject(ctx, projectUUID)
		if err != nil {
			fmt.Printf("[worker][grype] list components failed project=%s bom=%s: %v\n", projectUUID, bomUUID, err)
			return
		}

		compByNameVer := make(map[string]domain.Component, len(components))
		for _, c := range components {
			if c.BOMUUID != bomUUID {
				continue
			}
			compByNameVer[c.Name+"@"+c.Version] = c
		}
		seen := make(map[string]struct{}, len(existing))
		seenFindingIdx := make(map[string]int, len(existing))
		for i, f := range existing {
			for _, k := range findingKeys(f.ComponentName, f.ComponentVersion, f.Vulnerability) {
				seen[k] = struct{}{}
				seenFindingIdx[k] = i
			}
		}

		added := make([]domain.Finding, 0, len(grypeAdds))
		updated := 0
		for _, gf := range grypeAdds {
			keys := findingKeys(gf.ComponentName, gf.ComponentVersion, gf.Vulnerability)
			dup := false
			matchedIdx := -1
			for _, k := range keys {
				if _, ok := seen[k]; ok {
					dup = true
					matchedIdx = seenFindingIdx[k]
					break
				}
			}
			if dup {
				if matchedIdx >= 0 {
					if mergeGrypeEnrichment(&existing[matchedIdx], gf) {
						updated++
					}
				}
				continue
			}
			for _, k := range keys {
				seen[k] = struct{}{}
				seenFindingIdx[k] = len(existing) + len(added)
			}
			gf.UUID = newUUID()
			gf.ProjectUUID = projectUUID
			gf.BOMUUID = bomUUID
			gf.Delta = domain.DeltaNew
			gf.Gate = "pass"
			gf.PolicyAction = "allow"
			gf.AnalysisState = "NOT_SET"
			gf.FoundAt = time.Now().UTC()
			if c, ok := compByNameVer[gf.ComponentName+"@"+gf.ComponentVersion]; ok {
				gf.ComponentUUID = c.UUID
				gf.ComponentRelation = c.Relation
				if gf.ComponentPurl == "" {
					gf.ComponentPurl = c.Purl
				}
			}
			added = append(added, gf)
		}

		if len(added) == 0 && updated == 0 {
			fmt.Printf("[worker][grype] only duplicates bom=%s (%s)\n", bomUUID, time.Since(start).Round(time.Millisecond))
			return
		}
		for i := range added {
			if added[i].Vulnerability.Aliases == nil {
				added[i].Vulnerability.Aliases = []string{}
			}
			if added[i].Vulnerability.Refs == nil {
				added[i].Vulnerability.Refs = []string{}
			}
		}
		if len(added) > 0 {
			if err := s.stores.Findings.SaveBatch(ctx, added); err != nil {
				fmt.Printf("[worker][grype] save findings failed bom=%s: %v\n", bomUUID, err)
				return
			}
		}
		fmt.Printf("[worker][grype] async done bom=%s added=%d updated=%d total=%d matches=%d elapsed=%s\n",
			bomUUID, len(added), updated, len(existing)+len(added), len(grypeAdds), time.Since(start).Round(time.Millisecond))
	}()
}

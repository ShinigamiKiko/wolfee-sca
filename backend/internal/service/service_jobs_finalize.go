package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/modules"
	"sca-go/internal/repository"
)

func (s *Service) finalizeProcessedJob(
	ctx context.Context,
	job *domain.Job,
	startedAt time.Time,
	components []domain.Component,
	findings []domain.Finding,
	edges []domain.ComponentEdge,
	prevFindingsByKey map[string]domain.Finding,
	totalComp, parsedComp, skippedComp, unknownComp, scanFailedComp, systemComp int,
	scanMode string,
	hadScanErrors bool,
	newF, fixedF, unchangedF, directCount, transitiveCount int,
	sevCounts map[string]int,
	fail func(error) error,
	setBOMStatus func(domain.BOMStatus),
) error {
	if totalComp > 0 && unknownComp == totalComp {
		return fail(fmt.Errorf("all components are unknown or invalid"))
	}
	if err := validateFinalizedArtifacts(job, components, findings, edges); err != nil {
		return fail(err)
	}

	currentKeys := make(map[string]bool, len(findings))
	for _, f := range findings {
		currentKeys[findingIdentityKey(f)] = true
	}
	compUUIDByKey := make(map[string]string, len(components))
	for _, c := range components {
		compUUIDByKey[c.Name+"@"+c.Version] = c.UUID
	}
	for key, prev := range prevFindingsByKey {
		if currentKeys[key] {
			continue
		}
		newCompUUID, ok := compUUIDByKey[prev.ComponentName+"@"+prev.ComponentVersion]
		if !ok {
			fixedF++
			continue
		}
		fixedF++
		prev.UUID = newUUID()
		prev.BOMUUID = job.BOMUUID
		prev.ComponentUUID = newCompUUID
		prev.Delta = domain.DeltaFixed
		if prev.Vulnerability.FixedVersion == "" || strings.HasPrefix(prev.Vulnerability.FixedVersion, ">") {
			lookupID := prev.Vulnerability.ID
			if lookupID == "" {
				lookupID = prev.Vulnerability.CVE
			}
			fixedVersion := modules.FixedVersionForVuln(ctx, lookupID)
			if strings.HasPrefix(fixedVersion, ">") && prev.ComponentVersion != "" {
				// The advisory gives only last_affected. The current BOM version
				// is the first verified non-affected version we can report.
				fixedVersion = prev.ComponentVersion
			}
			prev.Vulnerability.FixedVersion = fixedVersion
		}
		prev.Gate = "pass"
		prev.PolicyAction = "allow"
		prev.PolicyWhy = "fixed in current BOM"
		prev.FoundAt = time.Now().UTC()
		findings = append(findings, prev)
	}

	fmt.Printf("[worker] job=%s finalizing: %d components, %d findings (new=%d fixed=%d unchanged=%d)\n",
		job.UUID[:8], len(components), len(findings), newF, fixedF, unchangedF)

	bomStatusStr := string(domain.BOMStatusActive)
	if hadScanErrors && scanFailedComp > 0 {
		bomStatusStr = string(domain.BOMStatusPartial)
	}
	summary := domain.ImportSummary{
		TotalComponents:      totalComp,
		ParsedComponents:     parsedComp,
		SkippedComponents:    skippedComp,
		UnknownComponents:    unknownComp,
		ScanFailedComponents: scanFailedComp,
		SystemComponents:     systemComp,
		ScanMode:             scanMode,
		FindingsTotal:        len(findings),
		NewFindings:          newF,
		FixedFindings:        fixedF,
		UnchangedFindings:    unchangedF,
		DirectDeps:           directCount,
		TransitiveDeps:       transitiveCount,
		CriticalCount:        sevCounts["CRITICAL"],
		HighCount:            sevCounts["HIGH"],
		MediumCount:          sevCounts["MEDIUM"],
		LowCount:             sevCounts["LOW"],
		BOMStatus:            bomStatusStr,
		DurationMs:           time.Since(startedAt).Milliseconds(),
		ProcessedAt:          time.Now().UTC(),
	}

	if hadScanErrors && scanFailedComp > 0 && parsedComp == 0 && (totalComp-unknownComp-skippedComp) > 0 {
		return fail(fmt.Errorf("scanner unavailable: all %d components failed to scan", scanFailedComp))
	}
	finalStatus := domain.BOMStatusActive
	supersedePartialOnly := false
	if hadScanErrors && scanFailedComp > 0 {
		finalStatus = domain.BOMStatusPartial
		supersedePartialOnly = true
	}
	if atomicFinalizer, ok := s.stores.Jobs.(repository.AtomicJobFinalizer); ok {
		if err := atomicFinalizer.FinalizeProcessedBOM(ctx, repository.FinalizeProcessedBOMInput{
			ProjectUUID:          job.ProjectUUID,
			BranchUUID:           job.BranchUUID,
			BOMUUID:              job.BOMUUID,
			Components:           components,
			Findings:             findings,
			Edges:                edges,
			Summary:              summary,
			FinalStatus:          finalStatus,
			SupersedePartialOnly: supersedePartialOnly,
		}); err != nil {
			return fail(fmt.Errorf("atomic finalize processed bom: %w", err))
		}
		setBOMStatus(finalStatus)
		s.notifyScanComplete(job, findings, summary)
		return nil
	}

	if len(components) > 0 {
		if err := s.stores.Components.SaveBatch(ctx, components); err != nil {
			return fail(fmt.Errorf("save components: %w", err))
		}
	}
	if len(findings) > 0 {
		if err := s.stores.Findings.SaveBatch(ctx, findings); err != nil {
			return fail(fmt.Errorf("save findings: %w", err))
		}
		fmt.Printf("[worker] job=%s saved %d findings to DB\n", job.UUID[:8], len(findings))
	} else {
		fmt.Printf("[worker] job=%s no findings to save\n", job.UUID[:8])
	}
	if len(edges) > 0 && s.stores.Edges != nil {
		if err := s.stores.Edges.SaveBatch(ctx, edges); err != nil {
			return fail(fmt.Errorf("save component edges: %w", err))
		}
	}

	if err := s.stores.BOMs.UpdateSummary(ctx, job.BOMUUID, summary); err != nil {
		return fail(fmt.Errorf("update bom summary: %w", err))
	}

	if hadScanErrors && scanFailedComp > 0 {
		_ = s.stores.BOMs.SupersedeBranchPartials(ctx, job.ProjectUUID, job.BranchUUID)
		setBOMStatus(domain.BOMStatusPartial)
	} else {
		if err := s.stores.BOMs.SupersedeBranch(ctx, job.ProjectUUID, job.BranchUUID); err != nil {
			return fail(fmt.Errorf("supersede active bom: %w", err))
		}
		setBOMStatus(domain.BOMStatusActive)
	}

	s.notifyScanComplete(job, findings, summary)
	return nil
}

func validateFinalizedArtifacts(job *domain.Job, components []domain.Component, findings []domain.Finding, edges []domain.ComponentEdge) error {
	if job == nil || job.ProjectUUID == "" || job.BOMUUID == "" {
		return fmt.Errorf("cannot finalize BOM without project and BOM identity")
	}

	componentIDs := make(map[string]struct{}, len(components))
	for _, component := range components {
		if component.ProjectUUID != job.ProjectUUID || component.BOMUUID != job.BOMUUID {
			return fmt.Errorf("component %q is not owned by project %s and BOM %s", component.UUID, job.ProjectUUID, job.BOMUUID)
		}
		componentIDs[component.UUID] = struct{}{}
	}
	for _, finding := range findings {
		if finding.ProjectUUID != job.ProjectUUID || finding.BOMUUID != job.BOMUUID {
			return fmt.Errorf("finding %q is not owned by project %s and BOM %s", finding.UUID, job.ProjectUUID, job.BOMUUID)
		}
		if _, ok := componentIDs[finding.ComponentUUID]; !ok {
			return fmt.Errorf("finding %q references component %q outside the finalized BOM", finding.UUID, finding.ComponentUUID)
		}
	}
	for _, edge := range edges {
		if edge.ProjectUUID != job.ProjectUUID || edge.BOMUUID != job.BOMUUID {
			return fmt.Errorf("component edge is not owned by project %s and BOM %s", job.ProjectUUID, job.BOMUUID)
		}
	}
	return nil
}

package service

import (
	"context"
	"fmt"
	"time"

	"sca-go/internal/domain"
)

func (s *Service) processJob(ctx context.Context, job *domain.Job) (retErr error) {
	startedAt := time.Now()
	fmt.Printf("[worker] processJob start job=%s project=%s bom=%s\n", job.UUID, job.ProjectUUID, job.BOMUUID)
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("[worker] processJob panic job=%s err=%v\n", job.UUID, r)
			_ = s.stores.BOMs.UpdateStatus(ctx, job.BOMUUID, domain.BOMStatusFailed)
			retErr = fmt.Errorf("panic: %v", r)
		}
	}()
	setBOMStatus := func(status domain.BOMStatus) {
		_ = s.stores.BOMs.UpdateStatus(ctx, job.BOMUUID, status)
	}
	fail := func(err error) error {
		fmt.Printf("[worker] processJob error job=%s err=%v\n", job.UUID, err)
		setBOMStatus(domain.BOMStatusFailed)
		return err
	}

	bom, err := s.stores.BOMs.GetByID(ctx, job.BOMUUID)
	if err != nil {
		return fail(fmt.Errorf("bom not found: %w", err))
	}

	fullDoc, err := parseJobBOMDocument(bom.Raw)
	if err != nil {
		return fail(fmt.Errorf("parse bom: %w", err))
	}

	cfg, err := s.loadProjectRulesConfig(ctx, job.ProjectUUID)
	if err != nil {
		return fail(fmt.Errorf("rules: %w", err))
	}

	relationMap := buildRelationMap(fullDoc)
	prevFindingsByKey, err := s.loadPreviousFindingsByKey(ctx, job)
	if err != nil {
		return fail(fmt.Errorf("previous findings: %w", err))
	}

	scanCache := s.runPreScanPhase(ctx, job, fullDoc, cfg)
	components, findings, edges, m := s.buildPostScanArtifacts(ctx, job, fullDoc, cfg, relationMap, scanCache, prevFindingsByKey)

	fmt.Printf("[worker] finalize start job=%s comps=%d findings=%d edges=%d\n", job.UUID, len(components), len(findings), len(edges))
	if err := s.finalizeProcessedJob(
		ctx, job, startedAt, components, findings, edges, prevFindingsByKey,
		m.totalComp, m.parsedComp, m.skippedComp, m.unknownComp, m.scanFailedComp, m.systemComp, m.scanMode, m.hadScanErrors,
		m.newF, m.fixedF, m.unchangedF, m.directCount, m.transitiveCount, m.sevCounts,
		fail, setBOMStatus,
	); err != nil {
		return err
	}
	fmt.Printf("[worker] finalize done job=%s\n", job.UUID)

	if grypeHelperEnabled() {
		fmt.Printf("[worker][grype] scheduling job=%s project=%s bom=%s raw_len=%d\n", job.UUID, job.ProjectUUID, job.BOMUUID, len(bom.Raw))
		s.runGrypePostFinalize(job.ProjectUUID, job.BOMUUID, job.UUID, bom.Raw)
	} else {
		fmt.Printf("[worker][grype] helper disabled (set WOLFEE_GRYPE_HELPER=true) bom=%s project=%s\n", job.BOMUUID, job.ProjectUUID)
	}
	fmt.Printf("[worker] processJob finish job=%s project=%s bom=%s\n", job.UUID, job.ProjectUUID, job.BOMUUID)
	return nil
}

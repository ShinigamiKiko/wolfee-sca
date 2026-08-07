package service

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"sca-go/internal/domain"
)

const defaultBOMRetention = 20

type UploadBOMResult struct {
	ProjectUUID string `json:"projectUuid"`
	BranchUUID  string `json:"branchUuid,omitempty"`
	BOMUUID     string `json:"bomUuid"`
	JobUUID     string `json:"jobUuid"`
	Total       int    `json:"total"`
	Status      string `json:"status"`
}

func maxPendingScansPerProject() int {
	const fallback = 20
	v := strings.TrimSpace(os.Getenv("MAX_PENDING_SCANS_PER_PROJECT"))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return fallback
	}
	return n
}

func (s *Service) UploadBOM(ctx context.Context, projectUUID string, raw []byte) (UploadBOMResult, error) {
	return s.UploadBOMToBranch(ctx, projectUUID, "", raw)
}

func (s *Service) UploadBOMToBranch(ctx context.Context, projectUUID, branchRef string, raw []byte) (UploadBOMResult, error) {
	ok, err := s.stores.Projects.Exists(ctx, projectUUID)
	if err != nil {
		return UploadBOMResult{}, err
	}
	if !ok {
		return UploadBOMResult{}, ErrNotFound("project not found")
	}
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectScan); err != nil {
		return UploadBOMResult{}, err
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return UploadBOMResult{}, err
	}
	lockKey := projectUUID + "|" + branch.UUID
	uploadLocksMu.Lock()
	if _, locked := uploadLocks[lockKey]; locked {
		uploadLocksMu.Unlock()
		return UploadBOMResult{}, ErrConflict("upload already in progress for this project branch")
	}
	uploadLocks[lockKey] = struct{}{}
	uploadLocksMu.Unlock()
	defer func() {
		uploadLocksMu.Lock()
		delete(uploadLocks, lockKey)
		uploadLocksMu.Unlock()
	}()

	normalizedRaw, compCount, err := validateCycloneDX(raw)
	if err != nil {
		return UploadBOMResult{}, ErrBadRequest("invalid BOM: " + err.Error())
	}

	pendingJobs, _ := s.stores.Jobs.ListByBranch(ctx, projectUUID, branch.UUID)
	pendingCount := 0
	for _, j := range pendingJobs {
		if j.Status == JobPending || j.Status == JobProcessing {
			pendingCount++
		}
	}
	maxPending := maxPendingScansPerProject()
	if pendingCount >= maxPending {
		fmt.Printf("[upload] reject project=%s pending=%d limit=%d\n", projectUUID, pendingCount, maxPending)
		return UploadBOMResult{}, ErrConflict(fmt.Sprintf("too many pending scans for this project: %d in flight, limit %d — wait for current scans to finish or raise MAX_PENDING_SCANS_PER_PROJECT", pendingCount, maxPending))
	}

	bomHash := sha256Hex(normalizedRaw)
	existingBOMs, _ := s.stores.BOMs.ListByBranch(ctx, projectUUID, branch.UUID)
	for _, b := range existingBOMs {
		if b.Hash != bomHash {
			continue
		}
		for _, j := range pendingJobs {
			if j.BOMUUID != b.UUID {
				continue
			}
			switch j.Status {
			case JobPending, JobProcessing:
				return UploadBOMResult{ProjectUUID: projectUUID, BranchUUID: branch.UUID, BOMUUID: b.UUID, JobUUID: j.UUID, Total: compCount, Status: "queued"}, nil
			case JobDone, JobFailed:
			}
		}
	}

	bom := domain.BOM{
		UUID:        newUUID(),
		ProjectUUID: projectUUID,
		BranchUUID:  branch.UUID,
		UploadedAt:  time.Now().UTC(),
		Format:      "CycloneDX",
		Hash:        bomHash,
		Status:      domain.BOMStatusPending,
		Raw:         normalizedRaw,
	}
	previousBOMUUID := ""
	if active, aerr := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID); aerr == nil {
		previousBOMUUID = active.UUID
	}
	if err := s.stores.BOMs.Save(ctx, bom); err != nil {
		return UploadBOMResult{}, err
	}
	if _, perr := s.stores.BOMs.PruneOldBOMsByBranch(ctx, projectUUID, branch.UUID, s.bomRetentionCount()); perr != nil {
		fmt.Printf("[bom] prune failed project=%s: %v\n", projectUUID, perr)
	}

	job := domain.Job{
		UUID:            newUUID(),
		ProjectUUID:     projectUUID,
		BranchUUID:      branch.UUID,
		BOMUUID:         bom.UUID,
		PreviousBOMUUID: previousBOMUUID,
		Status:          domain.JobPending,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	if err := s.stores.Jobs.Create(ctx, job); err != nil {
		return UploadBOMResult{}, err
	}
	if s.stores.Branches != nil {
		_ = s.stores.Branches.Touch(ctx, branch.UUID, time.Now().UTC())
	}

	return UploadBOMResult{
		ProjectUUID: projectUUID,
		BranchUUID:  branch.UUID,
		BOMUUID:     bom.UUID,
		JobUUID:     job.UUID,
		Total:       compCount,
		Status:      "queued",
	}, nil
}

func (s *Service) GetLatestBOM(ctx context.Context, projectUUID string) (*domain.BOM, error) {
	return s.GetLatestBOMForBranch(ctx, projectUUID, "")
}

func (s *Service) GetLatestBOMForBranch(ctx context.Context, projectUUID, branchRef string) (*domain.BOM, error) {
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	bom, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return nil, ErrNotFound("no active BOM uploaded for this project")
	}
	return bom, nil
}

func (s *Service) GetBOMByID(ctx context.Context, bomUUID string) (*domain.BOM, error) {
	bom, err := s.stores.BOMs.GetByID(ctx, bomUUID)
	if err != nil {
		return nil, ErrNotFound("bom not found")
	}
	if err := s.checkProjectAccess(ctx, bom.ProjectUUID); err != nil {
		return nil, err
	}
	return bom, nil
}

func (s *Service) RescanActiveBOM(ctx context.Context, projectUUID string) (UploadBOMResult, error) {
	return s.RescanActiveBOMForBranch(ctx, projectUUID, "")
}

func (s *Service) RescanActiveBOMForBranch(ctx context.Context, projectUUID, branchRef string) (UploadBOMResult, error) {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectScan); err != nil {
		return UploadBOMResult{}, err
	}
	return s.queueRescanActiveBOM(ctx, projectUUID, branchRef)
}

func (s *Service) queueRescanActiveBOM(ctx context.Context, projectUUID, branchRef string) (UploadBOMResult, error) {
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return UploadBOMResult{}, err
	}
	bom, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return UploadBOMResult{}, ErrNotFound("no active BOM found for this project — upload one first")
	}
	existingJobs, _ := s.stores.Jobs.ListByBranch(ctx, projectUUID, branch.UUID)
	for _, j := range existingJobs {
		if j.Status == JobPending || j.Status == JobProcessing {
			return UploadBOMResult{ProjectUUID: projectUUID, BranchUUID: branch.UUID, BOMUUID: j.BOMUUID, JobUUID: j.UUID, Status: "queued"}, nil
		}
	}
	job := domain.Job{
		UUID:            newUUID(),
		ProjectUUID:     projectUUID,
		BranchUUID:      branch.UUID,
		BOMUUID:         bom.UUID,
		PreviousBOMUUID: bom.UUID,
		Status:          domain.JobPending,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	if err := s.stores.Jobs.Create(ctx, job); err != nil {
		return UploadBOMResult{}, err
	}
	fmt.Printf("[rescan] queued job=%s project=%s bom=%s (grype will re-run after finalize)\n",
		job.UUID, projectUUID, bom.UUID)
	return UploadBOMResult{ProjectUUID: projectUUID, BranchUUID: branch.UUID, BOMUUID: bom.UUID, JobUUID: job.UUID, Status: "queued"}, nil
}

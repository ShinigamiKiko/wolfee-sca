package service

import (
	"context"
	"fmt"
	"sync"

	"sca-go/internal/domain"
)

var (
	projectLocksMu sync.Mutex
	projectLocks   = make(map[string]struct{})
	uploadLocksMu  sync.Mutex
	uploadLocks    = make(map[string]struct{})
)

func (s *Service) GetJobStatus(ctx context.Context, jobUUID string) (domain.Job, error) {
	j, err := s.stores.Jobs.GetByID(ctx, jobUUID)
	if err != nil {
		return domain.Job{}, ErrNotFound(err.Error())
	}
	if err := s.checkProjectAccess(ctx, j.ProjectUUID); err != nil {
		return domain.Job{}, err
	}
	return *j, nil
}

func (s *Service) ListJobsByProject(ctx context.Context, projectUUID string) ([]domain.Job, error) {
	if err := s.checkProjectAccess(ctx, projectUUID); err != nil {
		return nil, err
	}
	return s.stores.Jobs.ListByProject(ctx, projectUUID)
}

func (s *Service) ListJobsByBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.Job, error) {
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	return s.stores.Jobs.ListByBranch(ctx, projectUUID, branch.UUID)
}

func (s *Service) ProcessNextJob(ctx context.Context) (bool, error) {
	job, err := s.stores.Jobs.ClaimNext(ctx)
	if err != nil {
		return false, err
	}
	if job == nil {
		return false, nil
	}
	fmt.Printf("[worker] claimed job=%s project=%s bom=%s grype_helper=%t\n", job.UUID, job.ProjectUUID, job.BOMUUID, grypeHelperEnabled())
	fmt.Printf("[worker] job started job=%s project=%s bom=%s\n", job.UUID, job.ProjectUUID, job.BOMUUID)

	lockKey := job.ProjectUUID + "|" + job.BranchUUID
	projectLocksMu.Lock()
	if _, locked := projectLocks[lockKey]; locked {
		projectLocksMu.Unlock()
		_ = s.updateJobStatusLogged(ctx, job.UUID, JobPending, "")
		return true, nil
	}
	projectLocks[lockKey] = struct{}{}
	projectLocksMu.Unlock()

	defer func() {
		projectLocksMu.Lock()
		delete(projectLocks, lockKey)
		projectLocksMu.Unlock()
	}()

	if err := s.processJob(ctx, job); err != nil {
		_ = s.updateJobStatusLogged(ctx, job.UUID, domain.JobFailed, err.Error())
		return true, err
	}
	_ = s.updateJobStatusLogged(ctx, job.UUID, domain.JobDone, "")
	return true, nil
}

func (s *Service) updateJobStatusLogged(ctx context.Context, jobUUID string, status domain.JobStatus, errMsg string) error {
	fmt.Printf("[worker] status update job=%s status=%s err=%s\n", jobUUID, status, errMsg)
	return s.stores.Jobs.UpdateStatus(ctx, jobUUID, status, errMsg)
}

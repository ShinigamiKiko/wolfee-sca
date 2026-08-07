package service

import (
	"context"
	"fmt"
	"time"

	"sca-go/internal/domain"
)

// ScheduleDueRescans queues rescans for the default branch only. A rescan is
// due relative to the most recent completed job, not relative to server start.
func (s *Service) ScheduleDueRescans(ctx context.Context, now time.Time) (int, error) {
	projects, err := s.stores.Projects.List(ctx)
	if err != nil {
		return 0, err
	}

	queued := 0
	for _, project := range projects {
		if !project.Active || project.RescanIntervalHours == nil {
			continue
		}
		branch, err := s.stores.Branches.GetDefault(ctx, project.UUID)
		if err != nil {
			return queued, fmt.Errorf("get default branch for project %s: %w", project.UUID, err)
		}
		active, err := s.stores.BOMs.GetActiveByBranch(ctx, project.UUID, branch.UUID)
		if err != nil || active == nil {
			continue
		}

		jobs, err := s.stores.Jobs.ListByBranch(ctx, project.UUID, branch.UUID)
		if err != nil {
			return queued, fmt.Errorf("list scan jobs for project %s: %w", project.UUID, err)
		}
		var lastCompleted time.Time
		for _, job := range jobs {
			if job.Status != domain.JobDone {
				continue
			}
			at := job.UpdatedAt
			if at.IsZero() {
				at = job.CreatedAt
			}
			if at.After(lastCompleted) {
				lastCompleted = at
			}
		}
		if !lastCompleted.IsZero() && now.Before(lastCompleted.Add(time.Duration(*project.RescanIntervalHours)*time.Hour)) {
			continue
		}

		if _, err := s.queueRescanActiveBOM(ctx, project.UUID, branch.UUID); err != nil {
			return queued, fmt.Errorf("queue scheduled rescan for project %s: %w", project.UUID, err)
		}
		queued++
	}
	return queued, nil
}

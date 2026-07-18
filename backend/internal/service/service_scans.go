package service

import (
	"context"

	"sca-go/internal/domain"
)

func (s *Service) GetScanHistoryByProject(ctx context.Context, projectUUID string) ([]domain.Job, error) {
	return s.GetScanHistoryByBranch(ctx, projectUUID, "")
}

func (s *Service) GetScanHistoryByBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.Job, error) {
	if _, err := s.GetProject(ctx, projectUUID); err != nil {
		return nil, err
	}
	return s.ListJobsByBranch(ctx, projectUUID, branchRef)
}

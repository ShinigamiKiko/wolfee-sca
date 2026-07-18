package service

import (
	"context"
	"strings"
	"time"

	"sca-go/internal/domain"
)

var imageSeverities = map[string]struct{}{
	"CRITICAL": {}, "HIGH": {}, "MEDIUM": {}, "LOW": {}, "UNKNOWN": {},
}

func normalizeImageSeverity(s string) string {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "NEGLIGIBLE", "INFO", "INFORMATIONAL":
		return "LOW"
	}
	if _, ok := imageSeverities[u]; ok {
		return u
	}
	return "UNKNOWN"
}

func computeImageCounts(vulns []domain.ImageVuln) domain.ImageScanCounts {
	c := domain.ImageScanCounts{}
	for _, v := range vulns {
		switch v.Severity {
		case "CRITICAL":
			c.Critical++
		case "HIGH":
			c.High++
		case "MEDIUM":
			c.Medium++
		case "LOW":
			c.Low++
		default:
			c.Unknown++
		}
	}
	c.Total = len(vulns)
	return c
}

func (s *Service) SaveImageScan(ctx context.Context, scan domain.ImageScan) (*domain.ImageScan, error) {
	if scan.ProjectUUID == "" {
		return nil, ErrBadRequest("projectUuid required")
	}
	if _, err := s.stores.Projects.GetByID(ctx, scan.ProjectUUID); err != nil {
		return nil, ErrNotFound("project not found")
	}
	if err := s.checkProjectPermission(ctx, scan.ProjectUUID, domain.ProjectScan); err != nil {
		return nil, err
	}
	branch, err := s.ResolveBranch(ctx, scan.ProjectUUID, scan.BranchUUID)
	if err != nil {
		return nil, err
	}
	scan.BranchUUID = branch.UUID
	for i := range scan.Vulnerabilities {
		scan.Vulnerabilities[i].Severity = normalizeImageSeverity(scan.Vulnerabilities[i].Severity)
	}
	scan.UUID = newUUID()
	scan.UploadedAt = time.Now().UTC()
	scan.Counts = computeImageCounts(scan.Vulnerabilities)
	if err := s.stores.ImageScans.Save(ctx, scan); err != nil {
		return nil, err
	}
	if s.stores.Branches != nil {
		_ = s.stores.Branches.Touch(ctx, branch.UUID, time.Now().UTC())
	}
	return &scan, nil
}

func (s *Service) ListImageScans(ctx context.Context, projectUUID string) ([]domain.ImageScan, error) {
	if err := s.checkProjectAccess(ctx, projectUUID); err != nil {
		return nil, err
	}
	return s.stores.ImageScans.ListByProject(ctx, projectUUID)
}

func (s *Service) ListImageScansForBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.ImageScan, error) {
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	return s.stores.ImageScans.ListByBranch(ctx, projectUUID, branch.UUID)
}

func (s *Service) GetImageScan(ctx context.Context, uuid string) (*domain.ImageScan, error) {
	scan, err := s.stores.ImageScans.GetByID(ctx, uuid)
	if err != nil {
		return nil, err
	}
	if scan != nil {
		if err := s.checkProjectAccess(ctx, scan.ProjectUUID); err != nil {
			return nil, err
		}
	}
	return scan, nil
}

func (s *Service) DeleteImageScan(ctx context.Context, uuid string) error {
	if scan, err := s.stores.ImageScans.GetByID(ctx, uuid); err == nil && scan != nil {
		if aerr := s.checkProjectAccess(ctx, scan.ProjectUUID); aerr != nil {
			return aerr
		}
	}
	return s.stores.ImageScans.Delete(ctx, uuid)
}

package service

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"sca-go/internal/domain"
)

const DefaultBranchName = "main"

func validateBranchName(name string) error {
	if name == "" {
		return ErrBadRequest("branch name is required")
	}
	if len(name) > 255 {
		return ErrBadRequest("branch name must not exceed 255 characters")
	}
	if name == "." || name == ".." || strings.HasPrefix(name, "-") ||
		strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(strings.ToLower(name), ".lock") ||
		strings.Contains(name, "..") || strings.Contains(name, "@{") || strings.Contains(name, "//") {
		return ErrBadRequest("invalid branch name")
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("~^:?*[\\", r) {
			return ErrBadRequest("invalid branch name")
		}
	}
	return nil
}

func (s *Service) createDefaultBranch(ctx context.Context, projectUUID string) (domain.ProjectBranch, error) {
	if s.stores.Branches == nil {
		return domain.ProjectBranch{ProjectUUID: projectUUID, Name: DefaultBranchName, IsDefault: true}, nil
	}
	if existing, err := s.stores.Branches.GetDefault(ctx, projectUUID); err == nil && existing != nil {
		return *existing, nil
	}
	branch := domain.ProjectBranch{
		UUID:           newUUID(),
		ProjectUUID:    projectUUID,
		Name:           DefaultBranchName,
		IsDefault:      true,
		CreatedAt:      time.Now().UTC(),
		LastActivityAt: time.Now().UTC(),
	}
	if err := s.stores.Branches.Create(ctx, branch); err != nil {
		if existing, getErr := s.stores.Branches.GetDefault(ctx, projectUUID); getErr == nil && existing != nil {
			return *existing, nil
		}
		return domain.ProjectBranch{}, err
	}
	return branch, nil
}

func (s *Service) CreateBranch(ctx context.Context, projectUUID, name string) (domain.ProjectBranch, error) {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectManageBranches); err != nil {
		return domain.ProjectBranch{}, err
	}
	name = strings.TrimSpace(name)
	if err := validateBranchName(name); err != nil {
		return domain.ProjectBranch{}, err
	}
	if _, err := s.GetProject(ctx, projectUUID); err != nil {
		return domain.ProjectBranch{}, err
	}
	if s.stores.Branches == nil {
		return domain.ProjectBranch{}, fmt.Errorf("branch storage is not configured")
	}
	if _, err := s.createDefaultBranch(ctx, projectUUID); err != nil {
		return domain.ProjectBranch{}, err
	}
	if _, err := s.stores.Branches.GetByName(ctx, projectUUID, name); err == nil {
		return domain.ProjectBranch{}, ErrConflict("branch already exists")
	}
	branch := domain.ProjectBranch{
		UUID:           newUUID(),
		ProjectUUID:    projectUUID,
		Name:           name,
		CreatedAt:      time.Now().UTC(),
		LastActivityAt: time.Now().UTC(),
	}
	if err := s.stores.Branches.Create(ctx, branch); err != nil {
		return domain.ProjectBranch{}, ErrConflict("branch already exists")
	}
	return branch, nil
}

func (s *Service) GetOrCreateBranch(ctx context.Context, projectUUID, name string) (domain.ProjectBranch, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		b, err := s.ResolveBranch(ctx, projectUUID, "")
		return b, false, err
	}
	if err := validateBranchName(name); err != nil {
		return domain.ProjectBranch{}, false, err
	}
	if s.stores.Branches == nil {
		return domain.ProjectBranch{}, false, fmt.Errorf("branch storage is not configured")
	}
	if existing, err := s.stores.Branches.GetByName(ctx, projectUUID, name); err == nil && existing != nil {
		return *existing, false, nil
	}
	created, err := s.CreateBranch(ctx, projectUUID, name)
	if err == nil {
		return created, true, nil
	}
	if existing, getErr := s.stores.Branches.GetByName(ctx, projectUUID, name); getErr == nil && existing != nil {
		return *existing, false, nil
	}
	return domain.ProjectBranch{}, false, err
}

func (s *Service) ResolveBranch(ctx context.Context, projectUUID, ref string) (domain.ProjectBranch, error) {
	if err := s.checkProjectAccess(ctx, projectUUID); err != nil {
		return domain.ProjectBranch{}, err
	}
	if s.stores.Branches == nil {
		if strings.TrimSpace(ref) != "" {
			return domain.ProjectBranch{}, ErrNotFound("branch not found")
		}
		return domain.ProjectBranch{ProjectUUID: projectUUID, Name: DefaultBranchName, IsDefault: true}, nil
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		branch, err := s.stores.Branches.GetDefault(ctx, projectUUID)
		if err != nil {
			return s.createDefaultBranch(ctx, projectUUID)
		}
		return *branch, nil
	}
	if looksLikeUUID(ref) {
		if branch, err := s.stores.Branches.GetByID(ctx, ref); err == nil && branch.ProjectUUID == projectUUID {
			return *branch, nil
		}
	}
	branch, err := s.stores.Branches.GetByName(ctx, projectUUID, ref)
	if err != nil {
		return domain.ProjectBranch{}, ErrNotFound(fmt.Sprintf("branch %q not found", ref))
	}
	return *branch, nil
}

func (s *Service) ListBranches(ctx context.Context, projectUUID string) ([]domain.ProjectBranch, error) {
	if _, err := s.GetProject(ctx, projectUUID); err != nil {
		return nil, err
	}
	if s.stores.Branches == nil {
		return []domain.ProjectBranch{{ProjectUUID: projectUUID, Name: DefaultBranchName, IsDefault: true}}, nil
	}
	branches, err := s.stores.Branches.ListByProject(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	if len(branches) == 0 {
		branch, err := s.createDefaultBranch(ctx, projectUUID)
		if err != nil {
			return nil, err
		}
		branches = []domain.ProjectBranch{branch}
	}
	return branches, nil
}

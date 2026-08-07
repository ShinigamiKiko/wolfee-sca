package service

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"sca-go/internal/domain"
)

func (s *Service) CreateProject(ctx context.Context, p domain.Project) (domain.Project, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.Version = strings.TrimSpace(p.Version)
	p.Classifier = strings.ToUpper(strings.TrimSpace(p.Classifier))
	p.Description = strings.TrimSpace(p.Description)
	if p.Tags == nil {
		p.Tags = []string{}
	}

	if p.Name == "" {
		return domain.Project{}, fmt.Errorf("name is required")
	}
	for _, r := range p.Name {
		if unicode.In(r, unicode.Cyrillic) {
			return domain.Project{}, fmt.Errorf("cyrillic characters are not allowed in project name")
		}
	}
	if p.Classifier == "" {
		p.Classifier = "APPLICATION"
	}

	if p.Slug == "" {
		p.Slug = slugify(p.Name)
	}
	p.Slug, _ = s.uniqueSlug(ctx, p.Slug, "")

	exists, err := s.stores.Projects.ExistsByNameVersion(ctx, p.Name, p.Version)
	if err != nil {
		return domain.Project{}, err
	}
	if exists {
		return domain.Project{}, ErrConflict("a project with the specified name already exists")
	}

	if p.ParentUUID != "" {
		ok, err := s.stores.Projects.Exists(ctx, p.ParentUUID)
		if err != nil {
			return domain.Project{}, err
		}
		if !ok {
			return domain.Project{}, ErrNotFound("parent project not found")
		}
	}

	if p.UUID == "" {
		p.UUID = newUUID()
	}
	p.Active = true
	p.IsLatest = true
	p.CreatedAt = time.Now().UTC()

	if err := s.stores.Projects.Create(ctx, p); err != nil {
		return domain.Project{}, err
	}
	if _, err := s.createDefaultBranch(ctx, p.UUID); err != nil {
		_ = s.stores.Projects.Delete(ctx, p.UUID)
		return domain.Project{}, fmt.Errorf("create default branch: %w", err)
	}
	s.grantCreatorAccess(ctx, p.UUID)
	return p, nil
}

func (s *Service) GetProject(ctx context.Context, id string) (domain.Project, error) {
	if looksLikeUUID(id) {
		p, err := s.stores.Projects.GetByID(ctx, id)
		if err == nil {
			if err := s.checkProjectAccess(ctx, p.UUID); err != nil {
				return domain.Project{}, err
			}
			return *p, nil
		}
	}
	p, err := s.stores.Projects.GetBySlug(ctx, id)
	if err != nil {
		return domain.Project{}, ErrNotFound(fmt.Sprintf("project %q not found", id))
	}
	if err := s.checkProjectAccess(ctx, p.UUID); err != nil {
		return domain.Project{}, err
	}
	return *p, nil
}

func (s *Service) GetOrCreateBySlug(ctx context.Context, name, version string) (domain.Project, bool, error) {
	slug := slugify(name)
	p, err := s.stores.Projects.GetBySlug(ctx, slug)
	if err == nil {
		if aerr := s.checkProjectAccess(ctx, p.UUID); aerr != nil {
			return domain.Project{}, false, aerr
		}
		return *p, false, nil
	}
	created, err := s.CreateProject(ctx, domain.Project{
		Name:    name,
		Version: version,
		Slug:    slug,
	})
	if err != nil {
		return domain.Project{}, false, err
	}
	return created, true, nil
}

func (s *Service) uniqueSlug(ctx context.Context, base, excludeUUID string) (string, error) {
	candidate := base
	for i := 2; i <= 100; i++ {
		p, err := s.stores.Projects.GetBySlug(ctx, candidate)
		if err != nil {
			if isNotFoundErr(err) {
				return candidate, nil
			}
			return "", err
		}
		if excludeUUID != "" && p.UUID == excludeUUID {
			return candidate, nil
		}
		candidate = fmt.Sprintf("%s-%d", base, i)
	}
	return base + "-" + newUUID()[:8], nil
}

func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "not found")
}

func (s *Service) ListProjects(ctx context.Context) ([]domain.Project, error) {
	projects, err := s.stores.Projects.List(ctx)
	if err != nil {
		return nil, err
	}
	return s.filterProjectsByACL(ctx, projects)
}

func (s *Service) UpdateProject(ctx context.Context, p domain.Project) (domain.Project, error) {
	if err := s.checkProjectPermission(ctx, p.UUID, domain.ProjectAdmin); err != nil {
		return domain.Project{}, err
	}
	existing, err := s.GetProject(ctx, p.UUID)
	if err != nil {
		return domain.Project{}, err
	}
	if existing.Name != p.Name && p.Name != "" {
		newSlug := slugify(p.Name)
		newSlug, _ = s.uniqueSlug(ctx, newSlug, p.UUID)
		p.Slug = newSlug
	} else {
		p.Slug = existing.Slug
	}
	p.CreatedAt = existing.CreatedAt
	p.RescanIntervalHours = existing.RescanIntervalHours
	p.GovernanceUpdatedAt = existing.GovernanceUpdatedAt
	p.GovernanceUpdatedBy = existing.GovernanceUpdatedBy
	p.GovernanceRevision = existing.GovernanceRevision
	if err := s.stores.Projects.Update(ctx, p); err != nil {
		return domain.Project{}, err
	}
	return p, nil
}

func (s *Service) DeleteProject(ctx context.Context, id string) error {
	p, err := s.GetProject(ctx, id)
	if err != nil {
		return err
	}
	if err := s.checkProjectPermission(ctx, p.UUID, domain.ProjectAdmin); err != nil {
		return err
	}
	if err := s.stores.Projects.Delete(ctx, p.UUID); err != nil {
		return ErrNotFound(err.Error())
	}
	if s.stores.Branches != nil {
		_ = s.stores.Branches.DeleteByProject(ctx, p.UUID)
	}
	_ = s.stores.Findings.DeleteByProject(ctx, p.UUID)
	_ = s.stores.Components.DeleteByProject(ctx, p.UUID)
	if s.stores.Edges != nil {
		_ = s.stores.Edges.DeleteByProject(ctx, p.UUID)
	}
	_ = s.stores.BOMs.DeleteByProject(ctx, p.UUID)
	return nil
}

func (s *Service) DeleteBOM(ctx context.Context, bomUUID string) error {
	if bom, err := s.stores.BOMs.GetByID(ctx, bomUUID); err == nil && bom != nil {
		if aerr := s.checkProjectAccess(ctx, bom.ProjectUUID); aerr != nil {
			return aerr
		}
	}
	_ = s.stores.Findings.DeleteByBOM(ctx, bomUUID)
	_ = s.stores.Components.DeleteByBOM(ctx, bomUUID)
	if s.stores.Edges != nil {
		_ = s.stores.Edges.DeleteByBOM(ctx, bomUUID)
	}
	return s.stores.BOMs.Delete(ctx, bomUUID)
}

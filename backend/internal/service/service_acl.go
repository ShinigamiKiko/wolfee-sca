package service

import (
	"context"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
)

func errProjectAccessDenied() AppError {
	return AppError{Code: 403, Message: "access to project denied"}
}

func requiredGlobalPermissions(permission domain.ProjectPermission) []auth.Permission {
	switch permission {
	case domain.ProjectBrowse:
		return []auth.Permission{auth.ViewPortfolio}
	case domain.ProjectScan:
		return []auth.Permission{auth.BOMUpload}
	case domain.ProjectTriage:
		return []auth.Permission{auth.ViewVulnerability, auth.VulnerabilityAnalysis}
	case domain.ProjectManagePolicy:
		return []auth.Permission{auth.ViewPortfolio, auth.PolicyManagement}
	case domain.ProjectManageBranches:
		return []auth.Permission{auth.BOMUpload, auth.PortfolioManagement}
	case domain.ProjectAdmin:
		return []auth.Permission{auth.ViewPortfolio, auth.AccessManagement}
	default:
		return nil
	}
}

func globalPermissionSet(permissions []string) map[auth.Permission]bool {
	out := make(map[auth.Permission]bool, len(permissions))
	for _, permission := range permissions {
		out[auth.Permission(permission)] = true
	}
	return out
}

func projectPermissionCeiling(permissions []string, builtin bool) []domain.ProjectPermission {
	if builtin {
		return domain.AllProjectPermissions()
	}
	global := globalPermissionSet(permissions)
	out := make([]domain.ProjectPermission, 0, len(domain.AllProjectPermissions()))
	for _, projectPermission := range domain.AllProjectPermissions() {
		allowed := true
		for _, required := range requiredGlobalPermissions(projectPermission) {
			if !global[required] {
				allowed = false
				break
			}
		}
		if allowed {
			out = append(out, projectPermission)
		}
	}
	return out
}

func (s *Service) checkProjectAccess(ctx context.Context, projectUUID string) error {
	return s.checkProjectPermission(ctx, projectUUID, domain.ProjectBrowse)
}

func (s *Service) checkProjectPermission(ctx context.Context, projectUUID string, permission domain.ProjectPermission) error {
	p := auth.PrincipalFrom(ctx)
	if p == nil || p.Superuser || p.BypassACL() {
		return nil
	}
	for _, required := range requiredGlobalPermissions(permission) {
		if !p.Has(required) {
			return AppError{Code: 403, Message: "global permission " + string(required) + " is required"}
		}
	}
	if s.stores.ACL == nil {
		return nil
	}
	ok, err := s.stores.ACL.HasProjectPermission(ctx, projectUUID, p.TeamIDs, permission)
	if err != nil {
		return err
	}
	if !ok {
		return errProjectAccessDenied()
	}
	return nil
}

func (s *Service) filterProjectsByACL(ctx context.Context, projects []domain.Project) ([]domain.Project, error) {
	p := auth.PrincipalFrom(ctx)
	if p == nil || p.BypassACL() || s.stores.ACL == nil {
		return projects, nil
	}
	allowed, err := s.stores.ACL.ProjectUUIDsForTeams(ctx, p.TeamIDs)
	if err != nil {
		return nil, err
	}
	out := make([]domain.Project, 0, len(projects))
	for _, proj := range projects {
		if allowed[proj.UUID] {
			out = append(out, proj)
		}
	}
	return out, nil
}

func (s *Service) grantCreatorAccess(ctx context.Context, projectUUID string) {
	p := auth.PrincipalFrom(ctx)
	if p == nil || s.stores.ACL == nil {
		return
	}
	for _, teamID := range p.TeamIDs {
		_ = s.stores.ACL.GrantAllProjectPermissions(ctx, projectUUID, teamID)
	}
}

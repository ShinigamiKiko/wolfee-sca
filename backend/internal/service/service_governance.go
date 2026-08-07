package service

import (
	"context"
	"fmt"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
)

type BranchGovernance struct {
	domain.ProjectBranch
	BOMCount            int        `json:"bomCount"`
	FindingCount        int        `json:"findingCount"`
	ActiveScans         int        `json:"activeScans"`
	LastScanAt          *time.Time `json:"lastScanAt,omitempty"`
	EligibleForCleanup  bool       `json:"eligibleForCleanup"`
	CleanupEligibleAt   *time.Time `json:"cleanupEligibleAt,omitempty"`
	CanDelete           bool       `json:"canDelete"`
	DeleteBlockedReason string     `json:"deleteBlockedReason,omitempty"`
}

type CleanupSummary struct {
	Interval       string     `json:"interval"`
	EligibleNow    int        `json:"eligibleNow"`
	NextEligibleAt *time.Time `json:"nextEligibleAt,omitempty"`
}

type ProjectGovernance struct {
	BranchRetentionDays *int                       `json:"branchRetentionDays"`
	RescanIntervalHours *int                       `json:"rescanIntervalHours"`
	Permissions         []domain.ProjectPermission `json:"permissions"`
	Grants              []domain.ProjectTeamGrant  `json:"grants"`
	Teams               []TeamDTO                  `json:"teams"`
	Branches            []BranchGovernance         `json:"branches"`
	Cleanup             CleanupSummary             `json:"cleanup"`
	UpdatedAt           *time.Time                 `json:"updatedAt,omitempty"`
	UpdatedBy           string                     `json:"updatedBy,omitempty"`
	Revision            int                        `json:"revision"`
}

func validRetention(days *int) bool {
	if days == nil {
		return true
	}
	for _, value := range []int{1, 5, 15, 30} {
		if *days == value {
			return true
		}
	}
	return false
}

func validRescanInterval(hours *int) bool {
	if hours == nil {
		return true
	}
	for _, value := range []int{5, 12, 24, 120, 360, 720} {
		if *hours == value {
			return true
		}
	}
	return false
}

func validProjectPermission(permission domain.ProjectPermission) bool {
	for _, known := range domain.AllProjectPermissions() {
		if permission == known {
			return true
		}
	}
	return false
}

func containsProjectPermission(permissions []domain.ProjectPermission, wanted domain.ProjectPermission) bool {
	for _, permission := range permissions {
		if permission == wanted {
			return true
		}
	}
	return false
}

func (s *Service) governanceTeams(ctx context.Context) ([]TeamDTO, error) {
	teams, err := s.AdminListTeams(ctx)
	if err != nil {
		return nil, err
	}
	for i := range teams {
		teams[i].ProjectPermissionCeiling = projectPermissionCeiling(teams[i].Permissions, teams[i].Builtin)
	}
	return teams, nil
}

func (s *Service) branchGovernance(ctx context.Context, project domain.Project, now time.Time) ([]BranchGovernance, CleanupSummary, error) {
	branches, err := s.stores.Branches.ListByProject(ctx, project.UUID)
	if err != nil {
		return nil, CleanupSummary{}, err
	}
	out := make([]BranchGovernance, 0, len(branches))
	cleanup := CleanupSummary{Interval: "hourly"}
	for _, branch := range branches {
		detail := BranchGovernance{ProjectBranch: branch, CanDelete: !branch.IsDefault}
		if branch.IsDefault {
			detail.DeleteBlockedReason = "Default branch cannot be deleted"
		}
		jobs, err := s.stores.Jobs.ListByBranch(ctx, project.UUID, branch.UUID)
		if err != nil {
			return nil, CleanupSummary{}, err
		}
		for _, job := range jobs {
			at := job.UpdatedAt
			if at.IsZero() {
				at = job.CreatedAt
			}
			if !at.IsZero() && (detail.LastScanAt == nil || at.After(*detail.LastScanAt)) {
				copyAt := at
				detail.LastScanAt = &copyAt
			}
			if job.Status == domain.JobPending || job.Status == domain.JobProcessing {
				detail.ActiveScans++
			}
		}
		if detail.ActiveScans > 0 {
			detail.CanDelete = false
			detail.DeleteBlockedReason = "Branch has an active scan"
		}
		boms, err := s.stores.BOMs.ListByBranch(ctx, project.UUID, branch.UUID)
		if err != nil {
			return nil, CleanupSummary{}, err
		}
		detail.BOMCount = len(boms)
		for _, bom := range boms {
			if bom.Summary != nil {
				detail.FindingCount += bom.Summary.FindingsTotal
				continue
			}
			findings, err := s.stores.Findings.ListByBOM(ctx, bom.UUID)
			if err != nil {
				return nil, CleanupSummary{}, err
			}
			detail.FindingCount += len(findings)
		}
		if project.BranchRetentionDays != nil && !branch.IsDefault {
			activity := branch.LastActivityAt
			if activity.IsZero() {
				activity = branch.CreatedAt
			}
			eligibleAt := activity.Add(time.Duration(*project.BranchRetentionDays) * 24 * time.Hour)
			detail.CleanupEligibleAt = &eligibleAt
			detail.EligibleForCleanup = detail.ActiveScans == 0 && !eligibleAt.After(now)
			if detail.EligibleForCleanup {
				cleanup.EligibleNow++
			} else if eligibleAt.After(now) && (cleanup.NextEligibleAt == nil || eligibleAt.Before(*cleanup.NextEligibleAt)) {
				copyAt := eligibleAt
				cleanup.NextEligibleAt = &copyAt
			}
		}
		out = append(out, detail)
	}
	return out, cleanup, nil
}

func (s *Service) buildProjectGovernance(ctx context.Context, project domain.Project) (ProjectGovernance, error) {
	grants, err := s.stores.ACL.ProjectGrants(ctx, project.UUID)
	if err != nil {
		return ProjectGovernance{}, err
	}
	teams, err := s.governanceTeams(ctx)
	if err != nil {
		return ProjectGovernance{}, err
	}
	branches, cleanup, err := s.branchGovernance(ctx, project, time.Now().UTC())
	if err != nil {
		return ProjectGovernance{}, err
	}
	return ProjectGovernance{
		BranchRetentionDays: project.BranchRetentionDays, RescanIntervalHours: project.RescanIntervalHours,
		Permissions: domain.AllProjectPermissions(), Grants: grants, Teams: teams,
		Branches: branches, Cleanup: cleanup, UpdatedAt: project.GovernanceUpdatedAt,
		UpdatedBy: project.GovernanceUpdatedBy, Revision: project.GovernanceRevision,
	}, nil
}

func (s *Service) GetProjectGovernance(ctx context.Context, projectUUID string) (ProjectGovernance, error) {
	project, err := s.stores.Projects.GetByID(ctx, projectUUID)
	if err != nil {
		return ProjectGovernance{}, ErrNotFound("project not found")
	}
	if err = s.checkProjectPermission(ctx, projectUUID, domain.ProjectAdmin); err != nil {
		return ProjectGovernance{}, err
	}
	return s.buildProjectGovernance(ctx, *project)
}

func (s *Service) UpdateProjectGovernance(ctx context.Context, projectUUID string, retention, rescanIntervalHours *int, grants []domain.ProjectTeamGrant) (ProjectGovernance, error) {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectAdmin); err != nil {
		return ProjectGovernance{}, err
	}
	if !validRetention(retention) {
		return ProjectGovernance{}, ErrBadRequest("branchRetentionDays must be null, 1, 5, 15, or 30")
	}
	if !validRescanInterval(rescanIntervalHours) {
		return ProjectGovernance{}, ErrBadRequest("rescanIntervalHours must be null, 5, 12, 24, 120, 360, or 720")
	}
	seen := map[int64]bool{}
	for _, grant := range grants {
		if seen[grant.TeamID] {
			return ProjectGovernance{}, ErrBadRequest("duplicate team grant")
		}
		seen[grant.TeamID] = true
		team, err := s.stores.Teams.GetByID(ctx, grant.TeamID)
		if err != nil || team == nil {
			return ProjectGovernance{}, ErrBadRequest("unknown team")
		}
		globalPermissions, err := s.stores.Teams.ListPermissions(ctx, grant.TeamID)
		if err != nil {
			return ProjectGovernance{}, err
		}
		ceiling := projectPermissionCeiling(globalPermissions, team.Builtin)
		for _, permission := range grant.Permissions {
			if !validProjectPermission(permission) {
				return ProjectGovernance{}, ErrBadRequest("unknown project permission: " + string(permission))
			}
			if !containsProjectPermission(ceiling, permission) {
				return ProjectGovernance{}, ErrBadRequest(fmt.Sprintf("project permission %s exceeds global capability ceiling for team %s", permission, team.Name))
			}
		}
	}
	project, err := s.stores.Projects.GetByID(ctx, projectUUID)
	if err != nil {
		return ProjectGovernance{}, ErrNotFound("project not found")
	}
	project.BranchRetentionDays = retention
	project.RescanIntervalHours = rescanIntervalHours
	now := time.Now().UTC()
	project.GovernanceUpdatedAt = &now
	project.GovernanceRevision++
	project.GovernanceUpdatedBy = "system"
	if principal := auth.PrincipalFrom(ctx); principal != nil && principal.Username != "" {
		project.GovernanceUpdatedBy = principal.Username
	}
	if err = s.stores.Projects.Update(ctx, *project); err != nil {
		return ProjectGovernance{}, err
	}
	if err = s.stores.ACL.SetProjectGrants(ctx, projectUUID, grants); err != nil {
		return ProjectGovernance{}, err
	}
	return s.buildProjectGovernance(ctx, *project)
}

func (s *Service) DeleteBranch(ctx context.Context, projectUUID, branchRef string) error {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectManageBranches); err != nil {
		return err
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return err
	}
	if branch.IsDefault {
		return ErrBadRequest("default branch cannot be deleted")
	}
	jobs, err := s.stores.Jobs.ListByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		if job.Status == domain.JobPending || job.Status == domain.JobProcessing {
			return ErrConflict("branch has an active scan")
		}
	}
	return s.stores.Branches.Delete(ctx, branch.UUID)
}

func (s *Service) PruneInactiveBranches(ctx context.Context, now time.Time) ([]domain.ProjectBranch, error) {
	projects, err := s.stores.Projects.List(ctx)
	if err != nil {
		return nil, err
	}
	var deleted []domain.ProjectBranch
	for _, project := range projects {
		if project.BranchRetentionDays == nil {
			continue
		}
		cutoff := now.Add(-time.Duration(*project.BranchRetentionDays) * 24 * time.Hour)
		branches, err := s.stores.Branches.ListByProject(ctx, project.UUID)
		if err != nil {
			return deleted, err
		}
		for _, branch := range branches {
			lastActivity := branch.LastActivityAt
			if lastActivity.IsZero() {
				lastActivity = branch.CreatedAt
			}
			if branch.IsDefault || !lastActivity.Before(cutoff) {
				continue
			}
			jobs, err := s.stores.Jobs.ListByBranch(ctx, project.UUID, branch.UUID)
			if err != nil {
				return deleted, err
			}
			busy := false
			for _, job := range jobs {
				if job.Status == domain.JobPending || job.Status == domain.JobProcessing {
					busy = true
					break
				}
			}
			if busy {
				continue
			}
			if err := s.stores.Branches.Delete(ctx, branch.UUID); err != nil {
				return deleted, err
			}
			deleted = append(deleted, branch)
		}
	}
	return deleted, nil
}

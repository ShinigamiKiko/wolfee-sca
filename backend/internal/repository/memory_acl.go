package repository

import (
	"context"
	"sca-go/internal/domain"
	"sort"
	"sync"
)

type MemACLRepo struct {
	mu     sync.RWMutex
	grants map[string]map[int64]map[domain.ProjectPermission]bool
}

func NewMemACLRepo() *MemACLRepo {
	return &MemACLRepo{grants: map[string]map[int64]map[domain.ProjectPermission]bool{}}
}

func (r *MemACLRepo) TeamsForProject(_ context.Context, projectUUID string) ([]int64, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []int64
	for id := range r.grants[projectUUID] {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}
func (r *MemACLRepo) ProjectUUIDsForTeams(_ context.Context, teamIDs []int64) (map[string]bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[string]bool{}
	for project, teams := range r.grants {
		for _, id := range teamIDs {
			p := teams[id]
			if p[domain.ProjectBrowse] || p[domain.ProjectAdmin] {
				out[project] = true
				break
			}
		}
	}
	return out, nil
}
func (r *MemACLRepo) HasAccess(ctx context.Context, projectUUID string, teamIDs []int64) (bool, error) {
	return r.HasProjectPermission(ctx, projectUUID, teamIDs, domain.ProjectBrowse)
}
func (r *MemACLRepo) SetProjectTeams(ctx context.Context, projectUUID string, teamIDs []int64) error {
	grants := make([]domain.ProjectTeamGrant, 0, len(teamIDs))
	for _, id := range teamIDs {
		grants = append(grants, domain.ProjectTeamGrant{TeamID: id, Permissions: domain.AllProjectPermissions()})
	}
	return r.SetProjectGrants(ctx, projectUUID, grants)
}
func (r *MemACLRepo) GrantAccess(ctx context.Context, projectUUID string, teamID int64) error {
	return r.GrantAllProjectPermissions(ctx, projectUUID, teamID)
}
func (r *MemACLRepo) ProjectGrants(_ context.Context, projectUUID string) ([]domain.ProjectTeamGrant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.ProjectTeamGrant
	for id, perms := range r.grants[projectUUID] {
		g := domain.ProjectTeamGrant{TeamID: id}
		for _, p := range domain.AllProjectPermissions() {
			if perms[p] {
				g.Permissions = append(g.Permissions, p)
			}
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TeamID < out[j].TeamID })
	return out, nil
}
func (r *MemACLRepo) HasProjectPermission(_ context.Context, projectUUID string, teamIDs []int64, permission domain.ProjectPermission) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, id := range teamIDs {
		p := r.grants[projectUUID][id]
		if p[permission] || p[domain.ProjectAdmin] {
			return true, nil
		}
	}
	return false, nil
}
func (r *MemACLRepo) SetProjectGrants(_ context.Context, projectUUID string, grants []domain.ProjectTeamGrant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	teams := map[int64]map[domain.ProjectPermission]bool{}
	for _, g := range grants {
		set := map[domain.ProjectPermission]bool{}
		for _, p := range g.Permissions {
			set[p] = true
		}
		if len(set) > 0 {
			teams[g.TeamID] = set
		}
	}
	r.grants[projectUUID] = teams
	return nil
}
func (r *MemACLRepo) GrantAllProjectPermissions(_ context.Context, projectUUID string, teamID int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.grants[projectUUID] == nil {
		r.grants[projectUUID] = map[int64]map[domain.ProjectPermission]bool{}
	}
	set := map[domain.ProjectPermission]bool{}
	for _, p := range domain.AllProjectPermissions() {
		set[p] = true
	}
	r.grants[projectUUID][teamID] = set
	return nil
}

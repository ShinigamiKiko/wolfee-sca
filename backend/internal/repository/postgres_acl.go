package repository

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"sca-go/internal/domain"
)

type PgACLRepo struct{ db *pgxpool.Pool }

func NewPgACLRepo(db *pgxpool.Pool) *PgACLRepo { return &PgACLRepo{db: db} }

func (r *PgACLRepo) TeamsForProject(ctx context.Context, projectUUID string) ([]int64, error) {
	rows, err := r.db.Query(ctx, `SELECT DISTINCT team_id FROM project_team_permissions WHERE project_uuid=$1 ORDER BY team_id`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (r *PgACLRepo) ProjectUUIDsForTeams(ctx context.Context, teamIDs []int64) (map[string]bool, error) {
	out := map[string]bool{}
	if len(teamIDs) == 0 {
		return out, nil
	}
	rows, err := r.db.Query(ctx, `SELECT DISTINCT project_uuid FROM project_team_permissions WHERE team_id=ANY($1) AND permission IN ('BROWSE','ADMIN')`, teamIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (r *PgACLRepo) HasAccess(ctx context.Context, projectUUID string, teamIDs []int64) (bool, error) {
	return r.HasProjectPermission(ctx, projectUUID, teamIDs, domain.ProjectBrowse)
}

func (r *PgACLRepo) SetProjectTeams(ctx context.Context, projectUUID string, teamIDs []int64) error {
	grants := make([]domain.ProjectTeamGrant, 0, len(teamIDs))
	for _, id := range teamIDs {
		grants = append(grants, domain.ProjectTeamGrant{TeamID: id, Permissions: domain.AllProjectPermissions()})
	}
	return r.SetProjectGrants(ctx, projectUUID, grants)
}

func (r *PgACLRepo) GrantAccess(ctx context.Context, projectUUID string, teamID int64) error {
	return r.GrantAllProjectPermissions(ctx, projectUUID, teamID)
}

func (r *PgACLRepo) ProjectGrants(ctx context.Context, projectUUID string) ([]domain.ProjectTeamGrant, error) {
	rows, err := r.db.Query(ctx, `SELECT p.team_id,t.name,p.permission FROM project_team_permissions p JOIN teams t ON t.id=p.team_id WHERE p.project_uuid=$1 ORDER BY lower(t.name),p.permission`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[int64]*domain.ProjectTeamGrant{}
	order := []int64{}
	for rows.Next() {
		var id int64
		var name string
		var perm domain.ProjectPermission
		if err := rows.Scan(&id, &name, &perm); err != nil {
			return nil, err
		}
		g := byID[id]
		if g == nil {
			g = &domain.ProjectTeamGrant{TeamID: id, TeamName: name}
			byID[id] = g
			order = append(order, id)
		}
		g.Permissions = append(g.Permissions, perm)
	}
	out := make([]domain.ProjectTeamGrant, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out, rows.Err()
}

func (r *PgACLRepo) HasProjectPermission(ctx context.Context, projectUUID string, teamIDs []int64, permission domain.ProjectPermission) (bool, error) {
	if len(teamIDs) == 0 {
		return false, nil
	}
	var ok bool
	err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM project_team_permissions WHERE project_uuid=$1 AND team_id=ANY($2) AND permission IN ($3,'ADMIN'))`, projectUUID, teamIDs, string(permission)).Scan(&ok)
	return ok, err
}

func (r *PgACLRepo) SetProjectGrants(ctx context.Context, projectUUID string, grants []domain.ProjectTeamGrant) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `DELETE FROM project_team_permissions WHERE project_uuid=$1`, projectUUID); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM project_access WHERE project_uuid=$1`, projectUUID); err != nil {
		return err
	}
	for _, g := range grants {
		if len(g.Permissions) == 0 {
			continue
		}
		if _, err = tx.Exec(ctx, `INSERT INTO project_access(project_uuid,team_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, projectUUID, g.TeamID); err != nil {
			return err
		}
		for _, p := range g.Permissions {
			if _, err = tx.Exec(ctx, `INSERT INTO project_team_permissions(project_uuid,team_id,permission) VALUES($1,$2,$3)`, projectUUID, g.TeamID, string(p)); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

func (r *PgACLRepo) GrantAllProjectPermissions(ctx context.Context, projectUUID string, teamID int64) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `INSERT INTO project_access(project_uuid,team_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, projectUUID, teamID); err != nil {
		return err
	}
	for _, p := range domain.AllProjectPermissions() {
		if _, err = tx.Exec(ctx, `INSERT INTO project_team_permissions(project_uuid,team_id,permission) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, projectUUID, teamID, string(p)); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

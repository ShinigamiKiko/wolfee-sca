package repository

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgProjectBranchRepo struct{ db *pgxpool.Pool }

func NewPgProjectBranchRepo(db *pgxpool.Pool) *PgProjectBranchRepo {
	return &PgProjectBranchRepo{db: db}
}

func (r *PgProjectBranchRepo) Create(ctx context.Context, b domain.ProjectBranch) error {
	_, err := r.db.Exec(ctx, `
INSERT INTO project_branches (uuid, project_uuid, name, is_default, created_at, last_activity_at)
VALUES ($1,$2,$3,$4,$5,$6)`, b.UUID, b.ProjectUUID, b.Name, b.IsDefault, b.CreatedAt, b.LastActivityAt)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate key") {
			return fmt.Errorf("branch already exists")
		}
		return fmt.Errorf("create branch: %w", err)
	}
	return nil
}

func scanProjectBranch(row pgx.Row) (*domain.ProjectBranch, error) {
	b := &domain.ProjectBranch{}
	if err := row.Scan(&b.UUID, &b.ProjectUUID, &b.Name, &b.IsDefault, &b.CreatedAt, &b.LastActivityAt); err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("branch not found")
		}
		return nil, err
	}
	return b, nil
}

func (r *PgProjectBranchRepo) GetByID(ctx context.Context, uuid string) (*domain.ProjectBranch, error) {
	return scanProjectBranch(r.db.QueryRow(ctx, `
SELECT uuid, project_uuid, name, is_default, created_at, last_activity_at
FROM project_branches WHERE uuid=$1`, uuid))
}

func (r *PgProjectBranchRepo) GetByName(ctx context.Context, projectUUID, name string) (*domain.ProjectBranch, error) {
	return scanProjectBranch(r.db.QueryRow(ctx, `
SELECT uuid, project_uuid, name, is_default, created_at, last_activity_at
FROM project_branches WHERE project_uuid=$1 AND lower(name)=lower($2)`, projectUUID, name))
}

func (r *PgProjectBranchRepo) GetDefault(ctx context.Context, projectUUID string) (*domain.ProjectBranch, error) {
	return scanProjectBranch(r.db.QueryRow(ctx, `
SELECT uuid, project_uuid, name, is_default, created_at, last_activity_at
FROM project_branches WHERE project_uuid=$1 AND is_default=true LIMIT 1`, projectUUID))
}

func (r *PgProjectBranchRepo) ListByProject(ctx context.Context, projectUUID string) ([]domain.ProjectBranch, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, name, is_default, created_at, last_activity_at
FROM project_branches WHERE project_uuid=$1
ORDER BY is_default DESC, lower(name), created_at`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.ProjectBranch, 0)
	for rows.Next() {
		var b domain.ProjectBranch
		if err := rows.Scan(&b.UUID, &b.ProjectUUID, &b.Name, &b.IsDefault, &b.CreatedAt, &b.LastActivityAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (r *PgProjectBranchRepo) Touch(ctx context.Context, branchUUID string, at time.Time) error {
	_, err := r.db.Exec(ctx, `UPDATE project_branches SET last_activity_at=$2 WHERE uuid=$1`, branchUUID, at)
	return err
}

func (r *PgProjectBranchRepo) Delete(ctx context.Context, branchUUID string) error {
	tag, err := r.db.Exec(ctx, `DELETE FROM project_branches WHERE uuid=$1 AND is_default=false`, branchUUID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("branch not found or is default")
	}
	return nil
}

func (r *PgProjectBranchRepo) DeleteByProject(ctx context.Context, projectUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM project_branches WHERE project_uuid=$1`, projectUUID)
	return err
}

package repository

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgProjectRepo struct{ db *pgxpool.Pool }

func NewPgProjectRepo(db *pgxpool.Pool) *PgProjectRepo { return &PgProjectRepo{db: db} }

func (r *PgProjectRepo) Create(ctx context.Context, p domain.Project) error {
	_, err := r.db.Exec(ctx, `
INSERT INTO projects (uuid, slug, name, version, classifier, description,
                       active, is_latest, parent_uuid, tags, created_at, branch_retention_days, rescan_interval_hours)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		p.UUID, p.Slug, p.Name, p.Version, p.Classifier, p.Description,
		p.Active, p.IsLatest, nullIfEmpty(p.ParentUUID), p.Tags, p.CreatedAt, p.BranchRetentionDays, p.RescanIntervalHours,
	)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return fmt.Errorf("project already exists")
		}
		return fmt.Errorf("create project: %w", err)
	}
	return nil
}

func (r *PgProjectRepo) GetByID(ctx context.Context, uuid string) (*domain.Project, error) {
	row := r.db.QueryRow(ctx, `
SELECT uuid, slug, name, version, classifier, description,
       active, is_latest, COALESCE(parent_uuid,''), tags, created_at, branch_retention_days, rescan_interval_hours,
       governance_updated_at, governance_updated_by, governance_revision
FROM projects WHERE uuid = $1`, uuid)
	return scanProject(row)
}

func (r *PgProjectRepo) GetBySlug(ctx context.Context, slug string) (*domain.Project, error) {
	row := r.db.QueryRow(ctx, `
SELECT uuid, slug, name, version, classifier, description,
       active, is_latest, COALESCE(parent_uuid,''), tags, created_at, branch_retention_days, rescan_interval_hours,
       governance_updated_at, governance_updated_by, governance_revision
FROM projects WHERE slug = $1`, slug)
	return scanProject(row)
}

func (r *PgProjectRepo) List(ctx context.Context) ([]domain.Project, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, slug, name, version, classifier, description,
       active, is_latest, COALESCE(parent_uuid,''), tags, created_at, branch_retention_days, rescan_interval_hours,
       governance_updated_at, governance_updated_by, governance_revision
FROM projects ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectProjects(rows)
}

func (r *PgProjectRepo) Exists(ctx context.Context, uuid string) (bool, error) {
	var exists bool
	err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM projects WHERE uuid=$1)`, uuid).Scan(&exists)
	return exists, err
}

func (r *PgProjectRepo) ExistsByNameVersion(ctx context.Context, name, version string) (bool, error) {
	var exists bool
	err := r.db.QueryRow(ctx, `
SELECT EXISTS(SELECT 1 FROM projects WHERE lower(name)=lower($1) AND lower(version)=lower($2))`,
		name, version).Scan(&exists)
	return exists, err
}

func (r *PgProjectRepo) ExistsBySlug(ctx context.Context, slug string) (bool, error) {
	var exists bool
	err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM projects WHERE slug=$1)`, slug).Scan(&exists)
	return exists, err
}

func (r *PgProjectRepo) Update(ctx context.Context, p domain.Project) error {
	tag, err := r.db.Exec(ctx, `
UPDATE projects
SET slug=$1, name=$2, version=$3, classifier=$4, description=$5,
    active=$6, is_latest=$7, tags=$8, branch_retention_days=$9, rescan_interval_hours=$10,
    governance_updated_at=$11, governance_updated_by=$12, governance_revision=$13
WHERE uuid=$14`,
		p.Slug, p.Name, p.Version, p.Classifier, p.Description,
		p.Active, p.IsLatest, p.Tags, p.BranchRetentionDays, p.RescanIntervalHours,
		p.GovernanceUpdatedAt, p.GovernanceUpdatedBy, p.GovernanceRevision, p.UUID,
	)
	if err != nil {
		return fmt.Errorf("update project: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("project %q not found", p.UUID)
	}
	return nil
}

func (r *PgProjectRepo) Delete(ctx context.Context, uuid string) error {
	tag, err := r.db.Exec(ctx, `DELETE FROM projects WHERE uuid=$1`, uuid)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("project %q not found", uuid)
	}
	return nil
}

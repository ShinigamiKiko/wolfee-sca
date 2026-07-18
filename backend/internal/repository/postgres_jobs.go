package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgJobRepo struct{ db *pgxpool.Pool }

func NewPgJobRepo(db *pgxpool.Pool) *PgJobRepo { return &PgJobRepo{db: db} }

func (r *PgJobRepo) Create(ctx context.Context, j domain.Job) error {
	_, err := r.db.Exec(ctx, `
INSERT INTO jobs (uuid, project_uuid, branch_uuid, bom_uuid, previous_bom_uuid, status, error, created_at, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		j.UUID, j.ProjectUUID, j.BranchUUID, j.BOMUUID, nullIfEmpty(j.PreviousBOMUUID), string(j.Status), j.Error, j.CreatedAt, j.UpdatedAt,
	)
	return err
}

func (r *PgJobRepo) GetByID(ctx context.Context, uuid string) (*domain.Job, error) {
	j := &domain.Job{}
	var status string
	err := r.db.QueryRow(ctx, `
SELECT uuid, project_uuid, branch_uuid, bom_uuid, COALESCE(previous_bom_uuid,''), status, error, created_at, updated_at
FROM jobs WHERE uuid=$1`, uuid).
		Scan(&j.UUID, &j.ProjectUUID, &j.BranchUUID, &j.BOMUUID, &j.PreviousBOMUUID, &status, &j.Error, &j.CreatedAt, &j.UpdatedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("job %q not found", uuid)
		}
		return nil, err
	}
	j.Status = domain.JobStatus(status)
	return j, nil
}

func (r *PgJobRepo) ClaimNext(ctx context.Context) (*domain.Job, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	j := &domain.Job{}
	var status string
	err = tx.QueryRow(ctx, `
SELECT uuid, project_uuid, branch_uuid, bom_uuid, COALESCE(previous_bom_uuid,''), status, error, created_at, updated_at
FROM jobs
WHERE status = 'PENDING'
ORDER BY created_at ASC
LIMIT 1
FOR UPDATE SKIP LOCKED`).
		Scan(&j.UUID, &j.ProjectUUID, &j.BranchUUID, &j.BOMUUID, &j.PreviousBOMUUID, &status, &j.Error, &j.CreatedAt, &j.UpdatedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}

	_, err = tx.Exec(ctx, `UPDATE jobs SET status='PROCESSING', updated_at=NOW() WHERE uuid=$1`, j.UUID)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	j.Status = domain.JobProcessing
	return j, nil
}

func (r *PgJobRepo) ResetStuckJobs(ctx context.Context) (int, error) {
	tag, err := r.db.Exec(ctx, `
UPDATE jobs SET status='PENDING', updated_at=NOW()
WHERE status='PROCESSING'`)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (r *PgJobRepo) ReclaimStuckJobs(ctx context.Context, olderThan time.Duration) (int, error) {
	cutoff := time.Now().Add(-olderThan)
	tag, err := r.db.Exec(ctx, `
UPDATE jobs SET status='PENDING', updated_at=NOW()
WHERE status='PROCESSING' AND updated_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (r *PgJobRepo) UpdateStatus(ctx context.Context, uuid string, status domain.JobStatus, errMsg string) error {
	_, err := r.db.Exec(ctx, `
UPDATE jobs SET status=$1, error=$2, updated_at=NOW() WHERE uuid=$3`,
		string(status), errMsg, uuid)
	return err
}

func (r *PgJobRepo) ListByProject(ctx context.Context, projectUUID string) ([]domain.Job, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, branch_uuid, bom_uuid, COALESCE(previous_bom_uuid,''), status, error, created_at, updated_at
FROM jobs WHERE project_uuid=$1 ORDER BY created_at DESC`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Job
	for rows.Next() {
		var j domain.Job
		var status string
		if err := rows.Scan(&j.UUID, &j.ProjectUUID, &j.BranchUUID, &j.BOMUUID, &j.PreviousBOMUUID, &status, &j.Error, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		j.Status = domain.JobStatus(status)
		out = append(out, j)
	}
	return out, rows.Err()
}

func (r *PgJobRepo) ListByBranch(ctx context.Context, projectUUID, branchUUID string) ([]domain.Job, error) {
	if branchUUID == "" {
		return r.ListByProject(ctx, projectUUID)
	}
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, branch_uuid, bom_uuid, COALESCE(previous_bom_uuid,''), status, error, created_at, updated_at
FROM jobs WHERE project_uuid=$1 AND branch_uuid=$2 ORDER BY created_at DESC`, projectUUID, branchUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.Job, 0)
	for rows.Next() {
		var j domain.Job
		var status string
		if err := rows.Scan(&j.UUID, &j.ProjectUUID, &j.BranchUUID, &j.BOMUUID, &j.PreviousBOMUUID, &status, &j.Error, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		j.Status = domain.JobStatus(status)
		out = append(out, j)
	}
	return out, rows.Err()
}

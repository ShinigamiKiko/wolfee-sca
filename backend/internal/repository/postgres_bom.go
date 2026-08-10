package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgBOMRepo struct{ db *pgxpool.Pool }

func NewPgBOMRepo(db *pgxpool.Pool) *PgBOMRepo { return &PgBOMRepo{db: db} }

func (r *PgBOMRepo) Save(ctx context.Context, b domain.BOM) error {
	_, err := r.db.Exec(ctx, `
INSERT INTO boms (uuid, project_uuid, branch_uuid, format, hash, status, raw, uploaded_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		b.UUID, b.ProjectUUID, b.BranchUUID, b.Format, b.Hash, b.Status, b.Raw, b.UploadedAt,
	)
	if err == nil {
		var total int
		_ = r.db.QueryRow(ctx, `SELECT COUNT(1) FROM boms WHERE project_uuid=$1`, b.ProjectUUID).Scan(&total)
		log.Printf("[repo][bom] saved bom=%s project=%s status=%s hash=%s bytes=%d uploadedAt=%s",
			b.UUID, b.ProjectUUID, b.Status, b.Hash, len(b.Raw), b.UploadedAt.UTC().Format("2006-01-02T15:04:05Z"))
		log.Printf("[repo][bom] project=%s total_boms=%d (after save)", b.ProjectUUID, total)
	}
	return err
}

func (r *PgBOMRepo) PruneOldBOMs(ctx context.Context, projectUUID string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	tag, err := r.db.Exec(ctx, `
DELETE FROM boms
WHERE uuid IN (
    SELECT uuid FROM boms
    WHERE project_uuid = $1
      AND status <> 'ACTIVE'
    ORDER BY uploaded_at DESC
    OFFSET $2
)`, projectUUID, keep)
	if err != nil {
		return 0, fmt.Errorf("prune old boms: %w", err)
	}
	n := int(tag.RowsAffected())
	if n > 0 {
		log.Printf("[repo][bom] pruned %d old BOMs for project=%s (keep=%d)", n, projectUUID, keep)
	}
	return n, nil
}

func (r *PgBOMRepo) GetByID(ctx context.Context, uuid string) (*domain.BOM, error) {
	b := &domain.BOM{}
	var summaryJSON []byte
	err := r.db.QueryRow(ctx, `
SELECT uuid, project_uuid, branch_uuid, format, COALESCE(hash,''), COALESCE(status,'ACTIVE'), raw, summary, uploaded_at
FROM boms WHERE uuid=$1`, uuid).
		Scan(&b.UUID, &b.ProjectUUID, &b.BranchUUID, &b.Format, &b.Hash, &b.Status, &b.Raw, &summaryJSON, &b.UploadedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			log.Printf("[repo][bom] get_by_id miss bom=%s", uuid)
			return nil, fmt.Errorf("bom %q not found", uuid)
		}
		return nil, err
	}
	if len(summaryJSON) > 0 {
		var s domain.ImportSummary
		if json.Unmarshal(summaryJSON, &s) == nil {
			b.Summary = &s
		}
	}
	log.Printf("[repo][bom] get_by_id hit bom=%s project=%s status=%s hash=%s bytes=%d",
		b.UUID, b.ProjectUUID, b.Status, b.Hash, len(b.Raw))
	return b, nil
}

func (r *PgBOMRepo) ListByProject(ctx context.Context, projectUUID string) ([]domain.BOM, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, branch_uuid, format, COALESCE(hash,''), COALESCE(status,'ACTIVE'), raw, summary, uploaded_at
FROM boms WHERE project_uuid=$1 ORDER BY uploaded_at DESC`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.BOM
	for rows.Next() {
		var b domain.BOM
		var summaryJSON []byte
		if err := rows.Scan(&b.UUID, &b.ProjectUUID, &b.BranchUUID, &b.Format, &b.Hash, &b.Status, &b.Raw, &summaryJSON, &b.UploadedAt); err != nil {
			return nil, err
		}
		if len(summaryJSON) > 0 {
			var s domain.ImportSummary
			if json.Unmarshal(summaryJSON, &s) == nil {
				b.Summary = &s
			}
		}
		out = append(out, b)
	}
	log.Printf("[repo][bom] list_by_project project=%s count=%d", projectUUID, len(out))
	return out, rows.Err()
}

func (r *PgBOMRepo) GetActive(ctx context.Context, projectUUID string) (*domain.BOM, error) {
	b := &domain.BOM{}
	var summaryJSON []byte
	err := r.db.QueryRow(ctx, `
SELECT b.uuid, b.project_uuid, b.branch_uuid, b.format, COALESCE(b.hash,''), COALESCE(b.status,'ACTIVE'), b.raw, b.summary, b.uploaded_at
FROM boms b
JOIN project_branches pb ON pb.uuid=b.branch_uuid
WHERE b.project_uuid=$1 AND pb.is_default AND b.status IN ('ACTIVE','PARTIAL')
ORDER BY b.uploaded_at DESC, CASE WHEN b.status='ACTIVE' THEN 0 ELSE 1 END LIMIT 1`, projectUUID).
		Scan(&b.UUID, &b.ProjectUUID, &b.BranchUUID, &b.Format, &b.Hash, &b.Status, &b.Raw, &summaryJSON, &b.UploadedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			log.Printf("[repo][bom] get_active miss project=%s", projectUUID)
			return nil, fmt.Errorf("no active BOM for project %q", projectUUID)
		}
		return nil, err
	}
	if len(summaryJSON) > 0 {
		var s domain.ImportSummary
		if json.Unmarshal(summaryJSON, &s) == nil {
			b.Summary = &s
		}
	}
	log.Printf("[repo][bom] get_active hit project=%s bom=%s status=%s bytes=%d",
		projectUUID, b.UUID, b.Status, len(b.Raw))
	return b, nil
}

func (r *PgBOMRepo) SupersedeAll(ctx context.Context, projectUUID string) error {
	_, err := r.db.Exec(ctx, `
UPDATE boms SET status='SUPERSEDED'
WHERE project_uuid=$1 AND status IN ('ACTIVE','PARTIAL')`, projectUUID)
	return err
}

func (r *PgBOMRepo) SupersedeAllPartial(ctx context.Context, projectUUID string) error {
	_, err := r.db.Exec(ctx, `
UPDATE boms SET status='SUPERSEDED'
WHERE project_uuid=$1 AND status='PARTIAL'`, projectUUID)
	return err
}

func (r *PgBOMRepo) UpdateStatus(ctx context.Context, bomUUID string, status domain.BOMStatus) error {
	ct, err := r.db.Exec(ctx, `UPDATE boms SET status=$1 WHERE uuid=$2`, status, bomUUID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("bom %q not found", bomUUID)
	}
	return nil
}

func (r *PgBOMRepo) UpdateSummary(ctx context.Context, bomUUID string, summary domain.ImportSummary) error {
	data, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx, `UPDATE boms SET summary=$1 WHERE uuid=$2`, data, bomUUID)
	return err
}

func (r *PgBOMRepo) Delete(ctx context.Context, bomUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM boms WHERE uuid=$1`, bomUUID)
	return err
}

func (r *PgBOMRepo) DeleteByProject(ctx context.Context, projectUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM boms WHERE project_uuid=$1`, projectUUID)
	return err
}

func (r *PgBOMRepo) ListByBranch(ctx context.Context, projectUUID, branchUUID string) ([]domain.BOM, error) {
	if branchUUID == "" {
		return r.ListByProject(ctx, projectUUID)
	}
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, branch_uuid, format, COALESCE(hash,''), COALESCE(status,'ACTIVE'), raw, summary, uploaded_at
FROM boms WHERE project_uuid=$1 AND branch_uuid=$2 ORDER BY uploaded_at DESC`, projectUUID, branchUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.BOM, 0)
	for rows.Next() {
		var b domain.BOM
		var summaryJSON []byte
		if err := rows.Scan(&b.UUID, &b.ProjectUUID, &b.BranchUUID, &b.Format, &b.Hash, &b.Status, &b.Raw, &summaryJSON, &b.UploadedAt); err != nil {
			return nil, err
		}
		if len(summaryJSON) > 0 {
			var summary domain.ImportSummary
			if json.Unmarshal(summaryJSON, &summary) == nil {
				b.Summary = &summary
			}
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (r *PgBOMRepo) GetActiveByBranch(ctx context.Context, projectUUID, branchUUID string) (*domain.BOM, error) {
	if branchUUID == "" {
		return r.GetActive(ctx, projectUUID)
	}
	b := &domain.BOM{}
	var summaryJSON []byte
	err := r.db.QueryRow(ctx, `
SELECT uuid, project_uuid, branch_uuid, format, COALESCE(hash,''), COALESCE(status,'ACTIVE'), raw, summary, uploaded_at
FROM boms
WHERE project_uuid=$1 AND branch_uuid=$2 AND status IN ('ACTIVE','PARTIAL')
ORDER BY uploaded_at DESC, CASE WHEN status='ACTIVE' THEN 0 ELSE 1 END LIMIT 1`, projectUUID, branchUUID).
		Scan(&b.UUID, &b.ProjectUUID, &b.BranchUUID, &b.Format, &b.Hash, &b.Status, &b.Raw, &summaryJSON, &b.UploadedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("no active BOM for branch %q", branchUUID)
		}
		return nil, err
	}
	if len(summaryJSON) > 0 {
		var summary domain.ImportSummary
		if json.Unmarshal(summaryJSON, &summary) == nil {
			b.Summary = &summary
		}
	}
	return b, nil
}

func (r *PgBOMRepo) SupersedeBranch(ctx context.Context, projectUUID, branchUUID string) error {
	if branchUUID == "" {
		return r.SupersedeAll(ctx, projectUUID)
	}
	_, err := r.db.Exec(ctx, `
UPDATE boms SET status='SUPERSEDED'
WHERE project_uuid=$1 AND branch_uuid=$2 AND status IN ('ACTIVE','PARTIAL')`, projectUUID, branchUUID)
	return err
}

func (r *PgBOMRepo) SupersedeBranchPartials(ctx context.Context, projectUUID, branchUUID string) error {
	if branchUUID == "" {
		return r.SupersedeAllPartial(ctx, projectUUID)
	}
	_, err := r.db.Exec(ctx, `
UPDATE boms SET status='SUPERSEDED'
WHERE project_uuid=$1 AND branch_uuid=$2 AND status='PARTIAL'`, projectUUID, branchUUID)
	return err
}

func (r *PgBOMRepo) PruneOldBOMsByBranch(ctx context.Context, projectUUID, branchUUID string, keep int) (int, error) {
	if branchUUID == "" {
		return r.PruneOldBOMs(ctx, projectUUID, keep)
	}
	if keep < 1 {
		keep = 1
	}
	tag, err := r.db.Exec(ctx, `
DELETE FROM boms
WHERE uuid IN (
    SELECT uuid FROM boms
    WHERE project_uuid=$1 AND branch_uuid=$2 AND status <> 'ACTIVE'
    ORDER BY uploaded_at DESC
    OFFSET $3
)`, projectUUID, branchUUID, keep)
	if err != nil {
		return 0, fmt.Errorf("prune old branch boms: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

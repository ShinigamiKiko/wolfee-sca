package repository

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgAnalysisAuditRepo struct{ db *pgxpool.Pool }

func NewPgAnalysisAuditRepo(db *pgxpool.Pool) *PgAnalysisAuditRepo {
	return &PgAnalysisAuditRepo{db: db}
}

func (r *PgAnalysisAuditRepo) Append(ctx context.Context, e domain.AnalysisAudit) error {
	_, err := r.db.Exec(ctx, `
INSERT INTO analysis_audit (uuid,finding_uuid,project_uuid,old_state,new_state,comment,author,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		e.UUID, e.FindingUUID, e.ProjectUUID, e.OldState, e.NewState, e.Comment, e.Author, e.CreatedAt)
	return err
}

func (r *PgAnalysisAuditRepo) ListByFinding(ctx context.Context, findingUUID string) ([]domain.AnalysisAudit, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid,finding_uuid,project_uuid,old_state,new_state,comment,author,created_at
FROM analysis_audit WHERE finding_uuid=$1 ORDER BY created_at ASC`, findingUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AnalysisAudit
	for rows.Next() {
		var e domain.AnalysisAudit
		if err := rows.Scan(&e.UUID, &e.FindingUUID, &e.ProjectUUID, &e.OldState, &e.NewState, &e.Comment, &e.Author, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

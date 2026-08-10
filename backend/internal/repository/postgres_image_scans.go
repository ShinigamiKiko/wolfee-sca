package repository

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgImageScanRepo struct{ db *pgxpool.Pool }

func NewPgImageScanRepo(db *pgxpool.Pool) *PgImageScanRepo {
	return &PgImageScanRepo{db: db}
}

func (r *PgImageScanRepo) Save(ctx context.Context, s domain.ImageScan) error {
	vulns, err := json.Marshal(s.Vulnerabilities)
	if err != nil {
		return fmt.Errorf("marshal vulns: %w", err)
	}
	_, err = r.db.Exec(ctx, `
INSERT INTO image_scans
  (uuid, project_uuid, branch_uuid, image, scanner, scanned_at, uploaded_at,
   sev_critical, sev_high, sev_medium, sev_low, sev_unknown, sev_total,
   gate, blocking_vulns, vulnerabilities)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
ON CONFLICT (uuid) DO UPDATE SET
  image=EXCLUDED.image, scanner=EXCLUDED.scanner,
  scanned_at=EXCLUDED.scanned_at, uploaded_at=EXCLUDED.uploaded_at,
  sev_critical=EXCLUDED.sev_critical, sev_high=EXCLUDED.sev_high,
  sev_medium=EXCLUDED.sev_medium, sev_low=EXCLUDED.sev_low,
  sev_unknown=EXCLUDED.sev_unknown, sev_total=EXCLUDED.sev_total,
  gate=EXCLUDED.gate, blocking_vulns=EXCLUDED.blocking_vulns,
  vulnerabilities=EXCLUDED.vulnerabilities`,
		s.UUID, s.ProjectUUID, s.BranchUUID, s.Image, s.Scanner, s.ScannedAt, s.UploadedAt,
		s.Counts.Critical, s.Counts.High, s.Counts.Medium, s.Counts.Low, s.Counts.Unknown, s.Counts.Total,
		gateOrPass(s.Gate), s.BlockingVulns, vulns,
	)
	return err
}

// gateOrPass keeps the column non-empty for rows written before the gate
// existed, so callers can compare against "block" without a nil check.
func gateOrPass(gate string) string {
	if gate == "" {
		return "pass"
	}
	return gate
}

func scanImageScan(row pgx.Row, withVulns bool) (*domain.ImageScan, error) {
	s := &domain.ImageScan{}
	var vulnsRaw []byte
	var dest []any
	if withVulns {
		dest = []any{
			&s.UUID, &s.ProjectUUID, &s.BranchUUID, &s.Image, &s.Scanner, &s.ScannedAt, &s.UploadedAt,
			&s.Counts.Critical, &s.Counts.High, &s.Counts.Medium, &s.Counts.Low, &s.Counts.Unknown, &s.Counts.Total,
			&s.Gate, &s.BlockingVulns,
			&vulnsRaw,
		}
	} else {
		dest = []any{
			&s.UUID, &s.ProjectUUID, &s.BranchUUID, &s.Image, &s.Scanner, &s.ScannedAt, &s.UploadedAt,
			&s.Counts.Critical, &s.Counts.High, &s.Counts.Medium, &s.Counts.Low, &s.Counts.Unknown, &s.Counts.Total,
			&s.Gate, &s.BlockingVulns,
		}
	}
	if err := row.Scan(dest...); err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("image scan not found")
		}
		return nil, err
	}
	if withVulns && len(vulnsRaw) > 0 {
		if err := json.Unmarshal(vulnsRaw, &s.Vulnerabilities); err != nil {
			return nil, fmt.Errorf("decode vulns: %w", err)
		}
	}
	return s, nil
}

func (r *PgImageScanRepo) GetByID(ctx context.Context, uuid string) (*domain.ImageScan, error) {
	row := r.db.QueryRow(ctx, `
SELECT uuid, project_uuid, branch_uuid, image, scanner, scanned_at, uploaded_at,
       sev_critical, sev_high, sev_medium, sev_low, sev_unknown, sev_total,
       COALESCE(gate,'pass'), COALESCE(blocking_vulns,0),
       vulnerabilities
FROM image_scans WHERE uuid=$1`, uuid)
	return scanImageScan(row, true)
}

func (r *PgImageScanRepo) ListByProject(ctx context.Context, projectUUID string) ([]domain.ImageScan, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, branch_uuid, image, scanner, scanned_at, uploaded_at,
       sev_critical, sev_high, sev_medium, sev_low, sev_unknown, sev_total,
       COALESCE(gate,'pass'), COALESCE(blocking_vulns,0)
FROM image_scans
WHERE project_uuid=$1
ORDER BY uploaded_at DESC`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ImageScan
	for rows.Next() {
		s, err := scanImageScan(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

func (r *PgImageScanRepo) ListByBranch(ctx context.Context, projectUUID, branchUUID string) ([]domain.ImageScan, error) {
	if branchUUID == "" {
		return r.ListByProject(ctx, projectUUID)
	}
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, branch_uuid, image, scanner, scanned_at, uploaded_at,
       sev_critical, sev_high, sev_medium, sev_low, sev_unknown, sev_total,
       COALESCE(gate,'pass'), COALESCE(blocking_vulns,0)
FROM image_scans
WHERE project_uuid=$1 AND branch_uuid=$2
ORDER BY uploaded_at DESC`, projectUUID, branchUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.ImageScan, 0)
	for rows.Next() {
		scan, err := scanImageScan(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, *scan)
	}
	return out, rows.Err()
}

func (r *PgImageScanRepo) Delete(ctx context.Context, uuid string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM image_scans WHERE uuid=$1`, uuid)
	return err
}

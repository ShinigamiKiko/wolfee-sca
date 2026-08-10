package repository

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

// PgPortfolioGateRepo answers "what is the state of every project" with one
// query. The service can also derive this by evaluating projects one by one,
// which is simpler but costs a round of queries per project — fine for tens of
// projects, not for hundreds.
type PgPortfolioGateRepo struct{ db *pgxpool.Pool }

func NewPgPortfolioGateRepo(db *pgxpool.Pool) *PgPortfolioGateRepo {
	return &PgPortfolioGateRepo{db: db}
}

// The BOM picked per project must match GetActiveByBranch: newest upload wins,
// ACTIVE only breaking a tie against PARTIAL. Image reports are deduplicated to
// the newest per image, the same rule the per-project gate applies.
const portfolioGateQuery = `
WITH default_branch AS (
    SELECT uuid, project_uuid, name
    FROM project_branches
    WHERE is_default
),
active_bom AS (
    SELECT DISTINCT ON (b.project_uuid)
           b.project_uuid, b.uuid AS bom_uuid, b.branch_uuid, b.uploaded_at, b.summary
    FROM boms b
    JOIN default_branch db ON db.uuid = b.branch_uuid
    WHERE b.status IN ('ACTIVE', 'PARTIAL')
    ORDER BY b.project_uuid, b.uploaded_at DESC,
             CASE WHEN b.status = 'ACTIVE' THEN 0 ELSE 1 END
),
finding_stats AS (
    SELECT f.bom_uuid,
           count(*)                                                                  AS total,
           count(*) FILTER (WHERE f.gate = 'block')                                  AS blocking,
           count(*) FILTER (WHERE upper(f.vuln_severity) = 'CRITICAL')               AS critical,
           count(*) FILTER (WHERE upper(f.vuln_severity) = 'HIGH')                   AS high,
           count(*) FILTER (WHERE upper(f.vuln_severity) = 'MEDIUM')                 AS medium,
           count(*) FILTER (WHERE upper(f.vuln_severity) = 'LOW')                    AS low,
           count(*) FILTER (WHERE upper(f.vuln_severity)
                            NOT IN ('CRITICAL','HIGH','MEDIUM','LOW'))               AS unassigned,
           count(*) FILTER (WHERE f.vuln_has_poc)                                    AS with_poc,
           count(*) FILTER (WHERE f.vuln_in_kev)                                     AS in_kev,
           count(*) FILTER (WHERE f.suppressed)                                      AS suppressed,
           min(f.vuln_id) FILTER (WHERE f.gate = 'block')                            AS top_blocker
    FROM findings f
    JOIN active_bom a ON a.bom_uuid = f.bom_uuid
    GROUP BY f.bom_uuid
),
component_stats AS (
    SELECT c.bom_uuid,
           count(*)                                   AS packages,
           count(*) FILTER (WHERE c.is_toxic)         AS toxic,
           count(*) FILTER (WHERE c.is_malware)       AS malware
    FROM components c
    JOIN active_bom a ON a.bom_uuid = c.bom_uuid
    GROUP BY c.bom_uuid
),
newest_image AS (
    SELECT DISTINCT ON (i.project_uuid, i.image)
           i.project_uuid, i.image, i.gate, i.blocking_vulns,
           i.sev_total, i.sev_critical, i.sev_high, i.sev_medium, i.sev_low, i.sev_unknown
    FROM image_scans i
    JOIN default_branch db ON db.uuid = i.branch_uuid
    ORDER BY i.project_uuid, i.image, i.uploaded_at DESC
),
image_stats AS (
    SELECT project_uuid,
           count(*)                                       AS scans,
           coalesce(sum(sev_total), 0)                    AS vulns,
           coalesce(sum(blocking_vulns), 0)               AS blocking,
           coalesce(sum(sev_critical), 0)                 AS critical,
           coalesce(sum(sev_high), 0)                     AS high,
           coalesce(sum(sev_medium), 0)                   AS medium,
           coalesce(sum(sev_low), 0)                      AS low,
           coalesce(sum(sev_unknown), 0)                  AS unknown,
           bool_or(gate = 'block')                        AS blocked
    FROM newest_image
    GROUP BY project_uuid
)
SELECT p.uuid, p.name,
       db.uuid, db.name,
       a.bom_uuid,
       coalesce(a.uploaded_at, now()),
       coalesce((a.summary ->> 'processedAt')::timestamptz, a.uploaded_at),
       coalesce(fs.total, 0), coalesce(fs.blocking, 0),
       coalesce(fs.critical, 0) + coalesce(im.critical, 0),
       coalesce(fs.high, 0) + coalesce(im.high, 0),
       coalesce(fs.medium, 0) + coalesce(im.medium, 0),
       coalesce(fs.low, 0) + coalesce(im.low, 0),
       coalesce(fs.unassigned, 0) + coalesce(im.unknown, 0),
       coalesce(fs.with_poc, 0), coalesce(fs.in_kev, 0), coalesce(fs.suppressed, 0),
       coalesce(fs.top_blocker, ''),
       coalesce(cs.packages, 0), coalesce(cs.toxic, 0), coalesce(cs.malware, 0),
       coalesce(im.scans, 0), coalesce(im.vulns, 0), coalesce(im.blocking, 0),
       coalesce(fs.blocking, 0) > 0 OR coalesce(im.blocked, false)
FROM projects p
JOIN default_branch db ON db.project_uuid = p.uuid
JOIN active_bom a ON a.project_uuid = p.uuid
LEFT JOIN finding_stats fs ON fs.bom_uuid = a.bom_uuid
LEFT JOIN component_stats cs ON cs.bom_uuid = a.bom_uuid
LEFT JOIN image_stats im ON im.project_uuid = p.uuid`

func (r *PgPortfolioGateRepo) PortfolioGate(ctx context.Context) ([]domain.PortfolioQualityGateProject, error) {
	rows, err := r.db.Query(ctx, portfolioGateQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.PortfolioQualityGateProject, 0)
	for rows.Next() {
		var p domain.PortfolioQualityGateProject
		var uploadedAt, evaluatedAt time.Time
		var blocked bool
		if err := rows.Scan(
			&p.ProjectUUID, &p.ProjectName,
			&p.BranchUUID, &p.BranchName,
			&p.BOMUUID,
			&uploadedAt, &evaluatedAt,
			&p.FindingsTotal, &p.BlockingFindings,
			&p.Critical, &p.High, &p.Medium, &p.Low, &p.Unassigned,
			&p.WithPoC, &p.InKEV, &p.SuppressedFindings,
			&p.TopBlocker,
			&p.Packages, &p.ToxicComponents, &p.MalwareComponents,
			&p.ImageScans, &p.ImageVulnsTotal, &p.ImageBlockingVulns,
			&blocked,
		); err != nil {
			return nil, err
		}
		p.EvaluatedAt = evaluatedAt.UTC()
		if p.EvaluatedAt.IsZero() {
			p.EvaluatedAt = uploadedAt.UTC()
		}
		p.Gate, p.Pipeline = "pass", "passed"
		if blocked {
			p.Gate, p.Pipeline = "block", "failed"
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

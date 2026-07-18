package repository

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgFindingRepo struct{ db *pgxpool.Pool }

func NewPgFindingRepo(db *pgxpool.Pool) *PgFindingRepo { return &PgFindingRepo{db: db} }

func (r *PgFindingRepo) SaveBatch(ctx context.Context, fs []domain.Finding) error {
	if len(fs) == 0 {
		return nil
	}
	rows := make([][]any, len(fs))
	for i, f := range fs {
		pocJSON := "[]"
		if len(f.Vulnerability.PoCURLs) > 0 {
			if b, err := json.Marshal(f.Vulnerability.PoCURLs); err == nil {
				pocJSON = string(b)
			}
		}
		rows[i] = []any{
			f.UUID, f.ProjectUUID, f.BOMUUID, f.ComponentUUID, f.ComponentName, f.ComponentVersion,
			f.ComponentPurl, f.ComponentRelation, string(f.Delta),
			f.Vulnerability.ID, f.Vulnerability.CVE, f.Vulnerability.GHSA,
			f.Vulnerability.Summary, f.Vulnerability.Details, f.Vulnerability.Published,
			f.Vulnerability.Severity,
			f.Vulnerability.CVSS3, f.Vulnerability.CVSS3Vector, f.Vulnerability.CVSS3Scope,
			f.Vulnerability.CVSS2, f.Vulnerability.CVSS2Vector,
			f.Vulnerability.CVSS4, f.Vulnerability.CVSS4Vector, f.Vulnerability.CVSS4Scope,
			f.Vulnerability.EPSS, f.Vulnerability.EPSSPct,
			f.Vulnerability.InKEV, f.Vulnerability.HasPoC,
			pocJSON,
			f.Vulnerability.Fix, f.Vulnerability.Aliases, f.Vulnerability.Refs,
			f.Vulnerability.FixedVersion, f.Vulnerability.FixAvailable, f.Vulnerability.FromGrype,
			f.Vulnerability.IsMalware, f.Vulnerability.MalwareRef,
			f.Suppressed, f.AnalysisState,
			f.AnalysisComment, f.AnalysisBy,
			f.Gate, f.PolicyAction, f.PolicyWhy,
			f.FoundAt,
			f.VulnReachable, f.CallSite, f.CallLine,
		}
	}
	_, err := r.db.CopyFrom(ctx,
		pgx.Identifier{"findings"},
		[]string{
			"uuid", "project_uuid", "bom_uuid", "component_uuid", "component_name", "component_version",
			"component_purl", "component_relation", "delta",
			"vuln_id", "vuln_cve", "vuln_ghsa",
			"vuln_summary", "vuln_details", "vuln_published",
			"vuln_severity",
			"vuln_cvss3", "vuln_cvss3_vec", "vuln_cvss3_scope",
			"vuln_cvss2", "vuln_cvss2_vec",
			"vuln_cvss4", "vuln_cvss4_vec", "vuln_cvss4_scope",
			"vuln_epss", "vuln_epss_pct",
			"vuln_in_kev", "vuln_has_poc",
			"vuln_poc_urls",
			"vuln_fix", "vuln_aliases", "vuln_refs",
			"vuln_fixed_version", "vuln_fix_available", "vuln_from_grype",
			"vuln_is_malware", "vuln_malware_ref",
			"suppressed", "analysis_state",
			"analysis_comment", "analysis_by",
			"gate", "policy_action", "policy_why",
			"found_at",
			"vuln_reachable", "call_site", "call_line",
		},
		pgx.CopyFromRows(rows),
	)
	return err
}

func (r *PgFindingRepo) ListByProject(ctx context.Context, projectUUID string) ([]domain.Finding, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, COALESCE(bom_uuid,''), component_uuid, component_name, component_version,
       COALESCE(component_purl,''), COALESCE(component_relation,''), COALESCE(delta,''),
       vuln_id, vuln_cve, vuln_ghsa,
       vuln_summary, COALESCE(vuln_details,''), COALESCE(vuln_published,''),
       vuln_severity,
       vuln_cvss3, COALESCE(vuln_cvss3_vec,''), COALESCE(vuln_cvss3_scope,''),
       COALESCE(vuln_cvss2,0), COALESCE(vuln_cvss2_vec,''),
       COALESCE(vuln_cvss4,0), COALESCE(vuln_cvss4_vec,''), COALESCE(vuln_cvss4_scope,''),
       vuln_epss, COALESCE(vuln_epss_pct,0),
       vuln_in_kev, vuln_has_poc,
       COALESCE(vuln_poc_urls,'[]'::jsonb),
       vuln_fix, vuln_aliases, COALESCE(vuln_refs,'{}'),
       COALESCE(vuln_fixed_version,''), COALESCE(vuln_fix_available,false), COALESCE(vuln_from_grype,false),
       COALESCE(vuln_is_malware,false), COALESCE(vuln_malware_ref,''),
       suppressed, analysis_state,
       COALESCE(analysis_comment,''), COALESCE(analysis_by,''), analysis_at,
       gate, policy_action, policy_why, found_at,
       COALESCE(vuln_reachable,''), COALESCE(call_site,''), COALESCE(call_line,'')
FROM findings
WHERE project_uuid=$1
ORDER BY vuln_severity, vuln_cvss3 DESC, found_at DESC`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (r *PgFindingRepo) DeleteByProject(ctx context.Context, projectUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM findings WHERE project_uuid=$1`, projectUUID)
	return err
}

func (r *PgFindingRepo) DeleteByBOM(ctx context.Context, bomUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM findings WHERE bom_uuid=$1`, bomUUID)
	return err
}

func (r *PgFindingRepo) ListByBOM(ctx context.Context, bomUUID string) ([]domain.Finding, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, COALESCE(bom_uuid,''), component_uuid, component_name, component_version,
       COALESCE(component_purl,''), COALESCE(component_relation,''),
       COALESCE(delta,''),
       vuln_id, vuln_cve, vuln_ghsa, vuln_summary, COALESCE(vuln_details,''), COALESCE(vuln_published,''),
       vuln_severity, vuln_cvss3, COALESCE(vuln_cvss3_vec,''), COALESCE(vuln_cvss3_scope,''),
       COALESCE(vuln_cvss2,0), COALESCE(vuln_cvss2_vec,''),
       COALESCE(vuln_cvss4,0), COALESCE(vuln_cvss4_vec,''), COALESCE(vuln_cvss4_scope,''),
       vuln_epss, COALESCE(vuln_epss_pct,0),
       vuln_in_kev, vuln_has_poc, COALESCE(vuln_poc_urls,'[]'::jsonb),
       vuln_fix, vuln_aliases, COALESCE(vuln_refs,'{}'),
       COALESCE(vuln_fixed_version,''), COALESCE(vuln_fix_available,false), COALESCE(vuln_from_grype,false),
       COALESCE(vuln_is_malware,false), COALESCE(vuln_malware_ref,''),
       suppressed, analysis_state,
       COALESCE(analysis_comment,''), COALESCE(analysis_by,''), analysis_at,
       gate, policy_action, policy_why, found_at,
       COALESCE(vuln_reachable,''), COALESCE(call_site,''), COALESCE(call_line,'')
FROM findings WHERE bom_uuid=$1`, bomUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (r *PgFindingRepo) GetByUUID(ctx context.Context, findingUUID string) (*domain.Finding, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, COALESCE(bom_uuid,''), component_uuid, component_name, component_version,
       COALESCE(component_purl,''), COALESCE(component_relation,''), COALESCE(delta,''),
       vuln_id, vuln_cve, vuln_ghsa,
       vuln_summary, COALESCE(vuln_details,''), COALESCE(vuln_published,''),
       vuln_severity,
       vuln_cvss3, COALESCE(vuln_cvss3_vec,''), COALESCE(vuln_cvss3_scope,''),
       COALESCE(vuln_cvss2,0), COALESCE(vuln_cvss2_vec,''),
       COALESCE(vuln_cvss4,0), COALESCE(vuln_cvss4_vec,''), COALESCE(vuln_cvss4_scope,''),
       vuln_epss, COALESCE(vuln_epss_pct,0),
       vuln_in_kev, vuln_has_poc,
       COALESCE(vuln_poc_urls,'[]'::jsonb),
       vuln_fix, vuln_aliases, COALESCE(vuln_refs,'{}'),
       COALESCE(vuln_fixed_version,''), COALESCE(vuln_fix_available,false), COALESCE(vuln_from_grype,false),
       COALESCE(vuln_is_malware,false), COALESCE(vuln_malware_ref,''),
       suppressed, analysis_state,
       COALESCE(analysis_comment,''), COALESCE(analysis_by,''), analysis_at,
       gate, policy_action, policy_why, found_at,
       COALESCE(vuln_reachable,''), COALESCE(call_site,''), COALESCE(call_line,'')
FROM findings WHERE uuid=$1 LIMIT 1`, findingUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		return &f, rows.Err()
	}
	return nil, rows.Err()
}

func (r *PgFindingRepo) UpdateAnalysis(ctx context.Context, findingUUID, state, comment, author string) error {
	now := time.Now().UTC()
	suppressed := state == "NOT_AFFECTED" || state == "FALSE_POSITIVE"
	_, err := r.db.Exec(ctx, `
UPDATE findings SET
analysis_state=$1, analysis_comment=$2, analysis_by=$3, analysis_at=$4, suppressed=$5
WHERE uuid=$6`,
		state, comment, author, now, suppressed, findingUUID)
	return err
}

package repository

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"sca-go/internal/domain"
)

func (r *PgJobRepo) FinalizeProcessedBOM(ctx context.Context, in FinalizeProcessedBOMInput) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := copyComponentsTx(ctx, tx, in.Components); err != nil {
		return err
	}
	if err := copyFindingsTx(ctx, tx, in.Findings); err != nil {
		return err
	}
	if err := copyEdgesTx(ctx, tx, in.Edges); err != nil {
		return err
	}

	summaryJSON, err := json.Marshal(in.Summary)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE boms SET summary=$1 WHERE uuid=$2`, summaryJSON, in.BOMUUID); err != nil {
		return err
	}

	if in.SupersedePartialOnly {
		if _, err := tx.Exec(ctx, `
UPDATE boms SET status='SUPERSEDED'
WHERE project_uuid=$1 AND branch_uuid=$2 AND status='PARTIAL'`, in.ProjectUUID, in.BranchUUID); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(ctx, `
UPDATE boms SET status='SUPERSEDED'
WHERE project_uuid=$1 AND branch_uuid=$2 AND status IN ('ACTIVE','PARTIAL')`, in.ProjectUUID, in.BranchUUID); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE boms SET status=$1 WHERE uuid=$2`, in.FinalStatus, in.BOMUUID); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func copyComponentsTx(ctx context.Context, tx pgx.Tx, cs []domain.Component) error {
	if len(cs) == 0 {
		return nil
	}
	rows := make([][]any, len(cs))
	for i, c := range cs {
		parents := c.Parents
		if parents == nil {
			parents = []string{}
		}
		licenses := c.Licenses
		if licenses == nil {
			licenses = []string{}
		}
		malSources := c.MalwareSources
		if malSources == nil {
			malSources = []string{}
		}
		occurrences := c.Occurrences
		if occurrences == nil {
			occurrences = []string{}
		}
		rows[i] = []any{
			c.UUID, c.ProjectUUID, c.BOMUUID, c.Name, c.Version, c.ResolvedVersion,
			c.Purl, c.BomRef, c.System, c.Relation,
			c.IsToxic, c.ToxicType, c.ToxicDesc, c.ToxicCommit,
			c.IsMalware, c.MalwareID, c.MalwareRef, c.MalwareSummary, malSources, c.MalwareMismatch,
			c.IsDeprecated, licenses, parents,
			c.Reachable, c.ImportSite, c.ImportLine, c.PackageUsage,
			occurrences, c.IntroducedBy,
		}
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"components"}, []string{
		"uuid", "project_uuid", "bom_uuid", "name", "version", "resolved_version",
		"purl", "bom_ref", "system", "relation",
		"is_toxic", "toxic_type", "toxic_desc", "toxic_commit",
		"is_malware", "malware_id", "malware_ref", "malware_summary", "malware_sources", "malware_mismatch",
		"is_deprecated", "licenses", "parents",
		"reachable", "import_site", "import_line", "package_usage",
		"occurrences", "introduced_by",
	}, pgx.CopyFromRows(rows))
	return err
}

func copyFindingsTx(ctx context.Context, tx pgx.Tx, fs []domain.Finding) error {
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
			f.Suppressed, f.AnalysisState,
			f.AnalysisComment, f.AnalysisBy,
			f.Gate, f.PolicyAction, f.PolicyWhy,
			f.VulnReachable, f.CallSite, f.CallLine,
			f.FoundAt,
		}
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"findings"}, []string{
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
		"suppressed", "analysis_state",
		"analysis_comment", "analysis_by",
		"gate", "policy_action", "policy_why",
		"vuln_reachable", "call_site", "call_line",
		"found_at",
	}, pgx.CopyFromRows(rows))
	return err
}

func copyEdgesTx(ctx context.Context, tx pgx.Tx, edges []domain.ComponentEdge) error {
	if len(edges) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(edges))
	rows := make([][]any, 0, len(edges))
	for _, e := range edges {
		if e.ParentPurl == "" || e.ChildPurl == "" || e.BOMUUID == "" {
			continue
		}
		k := e.BOMUUID + "|" + e.ParentPurl + "|" + e.ChildPurl
		if seen[k] {
			continue
		}
		seen[k] = true
		src := e.Source
		if src == "" {
			src = "scanner"
		}
		rows = append(rows, []any{e.ProjectUUID, e.BOMUUID, e.ParentPurl, e.ChildPurl, src})
	}
	if len(rows) == 0 {
		return nil
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"component_edges"}, []string{
		"project_uuid", "bom_uuid", "parent_purl", "child_purl", "source",
	}, pgx.CopyFromRows(rows))
	return err
}

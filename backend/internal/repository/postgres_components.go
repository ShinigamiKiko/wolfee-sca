package repository

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgComponentRepo struct{ db *pgxpool.Pool }

func NewPgComponentRepo(db *pgxpool.Pool) *PgComponentRepo { return &PgComponentRepo{db: db} }

func (r *PgComponentRepo) SaveBatch(ctx context.Context, cs []domain.Component) error {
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
	_, err := r.db.CopyFrom(ctx,
		pgx.Identifier{"components"},
		[]string{
			"uuid", "project_uuid", "bom_uuid", "name", "version", "resolved_version",
			"purl", "bom_ref", "system", "relation",
			"is_toxic", "toxic_type", "toxic_desc", "toxic_commit",
			"is_malware", "malware_id", "malware_ref", "malware_summary", "malware_sources", "malware_mismatch",
			"is_deprecated", "licenses", "parents",
			"reachable", "import_site", "import_line", "package_usage",
			"occurrences", "introduced_by",
		},
		pgx.CopyFromRows(rows),
	)
	return err
}

func (r *PgComponentRepo) ListByProject(ctx context.Context, projectUUID string) ([]domain.Component, error) {
	rows, err := r.db.Query(ctx, `
SELECT uuid, project_uuid, bom_uuid, name, version,
       COALESCE(resolved_version,''), purl, COALESCE(bom_ref,''), system, relation,
       COALESCE(is_toxic,false), COALESCE(toxic_type,''), COALESCE(toxic_desc,''),
       COALESCE(toxic_commit,''),
       COALESCE(is_malware,false), COALESCE(malware_id,''), COALESCE(malware_ref,''),
       COALESCE(malware_summary,''), COALESCE(malware_sources,'{}'), COALESCE(malware_mismatch,''),
       COALESCE(is_deprecated,false), COALESCE(licenses,'{}'),
       COALESCE(parents,'{}'),
       COALESCE(reachable,''), COALESCE(import_site,''), COALESCE(import_line,''),
       COALESCE(package_usage,''),
       COALESCE(occurrences,'{}'), COALESCE(introduced_by,'')
FROM components
WHERE project_uuid=$1
ORDER BY name, version`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Component
	for rows.Next() {
		var c domain.Component
		if err := rows.Scan(
			&c.UUID, &c.ProjectUUID, &c.BOMUUID, &c.Name, &c.Version,
			&c.ResolvedVersion, &c.Purl, &c.BomRef, &c.System, &c.Relation,
			&c.IsToxic, &c.ToxicType, &c.ToxicDesc, &c.ToxicCommit,
			&c.IsMalware, &c.MalwareID, &c.MalwareRef, &c.MalwareSummary, &c.MalwareSources, &c.MalwareMismatch,
			&c.IsDeprecated, &c.Licenses, &c.Parents,
			&c.Reachable, &c.ImportSite, &c.ImportLine, &c.PackageUsage,
			&c.Occurrences, &c.IntroducedBy,
		); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r *PgComponentRepo) DeleteByBOM(ctx context.Context, bomUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM components WHERE bom_uuid=$1`, bomUUID)
	return err
}

func (r *PgComponentRepo) DeleteByProject(ctx context.Context, projectUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM components WHERE project_uuid=$1`, projectUUID)
	return err
}

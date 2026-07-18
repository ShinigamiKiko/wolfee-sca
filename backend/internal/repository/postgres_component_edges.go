package repository

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgComponentEdgeRepo struct{ db *pgxpool.Pool }

func NewPgComponentEdgeRepo(db *pgxpool.Pool) *PgComponentEdgeRepo {
	return &PgComponentEdgeRepo{db: db}
}

func (r *PgComponentEdgeRepo) SaveBatch(ctx context.Context, edges []domain.ComponentEdge) error {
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
	_, err := r.db.CopyFrom(ctx,
		pgx.Identifier{"component_edges"},
		[]string{"project_uuid", "bom_uuid", "parent_purl", "child_purl", "source"},
		pgx.CopyFromRows(rows),
	)
	return err
}

func (r *PgComponentEdgeRepo) ListByProject(ctx context.Context, projectUUID string) ([]domain.ComponentEdge, error) {
	rows, err := r.db.Query(ctx, `
SELECT project_uuid, bom_uuid, parent_purl, child_purl, source
FROM component_edges
WHERE project_uuid=$1`, projectUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ComponentEdge
	for rows.Next() {
		var e domain.ComponentEdge
		if err := rows.Scan(&e.ProjectUUID, &e.BOMUUID, &e.ParentPurl, &e.ChildPurl, &e.Source); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (r *PgComponentEdgeRepo) ListParents(ctx context.Context, projectUUID, childPurl string) ([]domain.ComponentEdge, error) {
	rows, err := r.db.Query(ctx, `
SELECT project_uuid, bom_uuid, parent_purl, child_purl, source
FROM component_edges
WHERE project_uuid=$1 AND child_purl=$2`, projectUUID, childPurl)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ComponentEdge
	for rows.Next() {
		var e domain.ComponentEdge
		if err := rows.Scan(&e.ProjectUUID, &e.BOMUUID, &e.ParentPurl, &e.ChildPurl, &e.Source); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (r *PgComponentEdgeRepo) ListChildren(ctx context.Context, projectUUID, parentPurl string) ([]domain.ComponentEdge, error) {
	rows, err := r.db.Query(ctx, `
SELECT project_uuid, bom_uuid, parent_purl, child_purl, source
FROM component_edges
WHERE project_uuid=$1 AND parent_purl=$2`, projectUUID, parentPurl)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ComponentEdge
	for rows.Next() {
		var e domain.ComponentEdge
		if err := rows.Scan(&e.ProjectUUID, &e.BOMUUID, &e.ParentPurl, &e.ChildPurl, &e.Source); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (r *PgComponentEdgeRepo) DeleteByBOM(ctx context.Context, bomUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM component_edges WHERE bom_uuid=$1`, bomUUID)
	return err
}

func (r *PgComponentEdgeRepo) DeleteByProject(ctx context.Context, projectUUID string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM component_edges WHERE project_uuid=$1`, projectUUID)
	return err
}

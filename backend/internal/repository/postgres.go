package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

func NewPool(ctx context.Context, url string, maxOpen, maxIdle int, maxLife time.Duration) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse db url: %w", err)
	}
	cfg.MaxConns = int32(maxOpen)
	cfg.MinConns = int32(maxIdle)
	cfg.MaxConnLifetime = maxLife

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping db: %w", err)
	}
	return pool, nil
}

func scanProject(row pgx.Row) (*domain.Project, error) {
	p := &domain.Project{}
	err := row.Scan(
		&p.UUID, &p.Slug, &p.Name, &p.Version, &p.Classifier, &p.Description,
		&p.Active, &p.IsLatest, &p.ParentUUID, &p.Tags, &p.CreatedAt, &p.BranchRetentionDays, &p.RescanIntervalHours,
		&p.GovernanceUpdatedAt, &p.GovernanceUpdatedBy, &p.GovernanceRevision,
	)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("project not found")
		}
		return nil, err
	}
	return p, nil
}

func collectProjects(rows pgx.Rows) ([]domain.Project, error) {
	var out []domain.Project
	for rows.Next() {
		p := domain.Project{}
		err := rows.Scan(
			&p.UUID, &p.Slug, &p.Name, &p.Version, &p.Classifier, &p.Description,
			&p.Active, &p.IsLatest, &p.ParentUUID, &p.Tags, &p.CreatedAt, &p.BranchRetentionDays, &p.RescanIntervalHours,
			&p.GovernanceUpdatedAt, &p.GovernanceUpdatedBy, &p.GovernanceRevision,
		)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func scanFinding(rows pgx.Rows) (domain.Finding, error) {
	f := domain.Finding{}
	var pocJSON []byte
	var delta string
	err := rows.Scan(
		&f.UUID, &f.ProjectUUID, &f.BOMUUID, &f.ComponentUUID, &f.ComponentName, &f.ComponentVersion,
		&f.ComponentPurl, &f.ComponentRelation, &delta,
		&f.Vulnerability.ID, &f.Vulnerability.CVE, &f.Vulnerability.GHSA,
		&f.Vulnerability.Summary, &f.Vulnerability.Details, &f.Vulnerability.Published,
		&f.Vulnerability.Severity,
		&f.Vulnerability.CVSS3, &f.Vulnerability.CVSS3Vector, &f.Vulnerability.CVSS3Scope,
		&f.Vulnerability.CVSS2, &f.Vulnerability.CVSS2Vector,
		&f.Vulnerability.CVSS4, &f.Vulnerability.CVSS4Vector, &f.Vulnerability.CVSS4Scope,
		&f.Vulnerability.EPSS, &f.Vulnerability.EPSSPct,
		&f.Vulnerability.InKEV, &f.Vulnerability.HasPoC,
		&pocJSON,
		&f.Vulnerability.Fix, &f.Vulnerability.Aliases, &f.Vulnerability.Refs,
		&f.Vulnerability.FixedVersion, &f.Vulnerability.FixAvailable, &f.Vulnerability.FromGrype,
		&f.Vulnerability.IsMalware, &f.Vulnerability.MalwareRef,
		&f.Suppressed, &f.AnalysisState,
		&f.AnalysisComment, &f.AnalysisBy, &f.AnalysisAt,
		&f.Gate, &f.PolicyAction, &f.PolicyWhy, &f.FoundAt,
		&f.VulnReachable, &f.CallSite, &f.CallLine,
	)
	if err != nil {
		return f, err
	}
	f.Delta = domain.FindingDelta(delta)
	if len(pocJSON) > 0 && string(pocJSON) != "[]" {
		_ = json.Unmarshal(pocJSON, &f.Vulnerability.PoCURLs)
	}
	return f, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

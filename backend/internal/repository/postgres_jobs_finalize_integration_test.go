package repository

import (
	"context"
	"io"
	"log"
	"os"
	"testing"
	"time"

	"sca-go/internal/domain"
)

func TestPgJobRepoFinalizeProcessedBOM_AtomicRollbackAndCommit(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()
	pool, err := NewPool(ctx, dsn, 4, 1, 2*time.Minute)
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}
	defer pool.Close()

	if err := Migrate(ctx, pool, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	repo := NewPgJobRepo(pool)
	projectUUID := "it-proj-" + time.Now().UTC().Format("20060102150405.000000000")
	branchUUID := "it-branch-" + projectUUID
	oldBOM := "it-old-bom-" + projectUUID
	newBOM := "it-new-bom-" + projectUUID

	_, err = pool.Exec(ctx, `
INSERT INTO projects(uuid, slug, name, version, classifier, description, active, is_latest, tags, created_at)
VALUES($1,$2,$3,'','APPLICATION','',true,true,'{}',NOW())`,
		projectUUID, "it-"+projectUUID, "it-"+projectUUID,
	)
	if err != nil {
		t.Fatalf("insert project: %v", err)
	}
	_, err = pool.Exec(ctx, `
INSERT INTO project_branches(uuid, project_uuid, name, is_default, created_at)
VALUES($1,$2,'main',true,NOW())`, branchUUID, projectUUID)
	if err != nil {
		t.Fatalf("insert branch: %v", err)
	}
	_, err = pool.Exec(ctx, `
INSERT INTO boms(uuid, project_uuid, branch_uuid, format, hash, status, raw, uploaded_at)
VALUES($1,$2,$3,'CycloneDX','h1','ACTIVE','{}'::bytea,NOW()),
      ($4,$2,$3,'CycloneDX','h2','PENDING','{}'::bytea,NOW())`,
		oldBOM, projectUUID, branchUUID, newBOM,
	)
	if err != nil {
		t.Fatalf("insert boms: %v", err)
	}

	badInput := FinalizeProcessedBOMInput{
		ProjectUUID: projectUUID,
		BranchUUID:  branchUUID,
		BOMUUID:     newBOM,
		Components: []domain.Component{
			{UUID: "it-c1-" + projectUUID, ProjectUUID: projectUUID, BOMUUID: newBOM, Name: "a", Version: "1.0.0", Purl: "pkg:npm/a@1.0.0", System: "NPM", Relation: "direct"},
		},
		Findings: []domain.Finding{
			{UUID: "it-f-dupe-" + projectUUID, ProjectUUID: projectUUID, BOMUUID: newBOM, ComponentUUID: "it-c1-" + projectUUID, ComponentName: "a", ComponentVersion: "1.0.0", FoundAt: time.Now().UTC(), Vulnerability: domain.Vulnerability{ID: "CVE-1", Severity: "HIGH"}},
			{UUID: "it-f-dupe-" + projectUUID, ProjectUUID: projectUUID, BOMUUID: newBOM, ComponentUUID: "it-c1-" + projectUUID, ComponentName: "a", ComponentVersion: "1.0.0", FoundAt: time.Now().UTC(), Vulnerability: domain.Vulnerability{ID: "CVE-2", Severity: "HIGH"}},
		},
		Summary:              domain.ImportSummary{TotalComponents: 1, FindingsTotal: 2},
		FinalStatus:          domain.BOMStatusActive,
		SupersedePartialOnly: false,
	}
	if err := repo.FinalizeProcessedBOM(ctx, badInput); err == nil {
		t.Fatalf("expected finalize to fail on duplicate finding UUID")
	}

	var compCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM components WHERE bom_uuid=$1`, newBOM).Scan(&compCount); err != nil {
		t.Fatalf("count components: %v", err)
	}
	if compCount != 0 {
		t.Fatalf("expected rollback to remove components, got %d rows", compCount)
	}

	okInput := FinalizeProcessedBOMInput{
		ProjectUUID: projectUUID,
		BranchUUID:  branchUUID,
		BOMUUID:     newBOM,
		Components: []domain.Component{
			{UUID: "it-c-ok-" + projectUUID, ProjectUUID: projectUUID, BOMUUID: newBOM, Name: "a", Version: "1.0.0", Purl: "pkg:npm/a@1.0.0", System: "NPM", Relation: "direct"},
		},
		Findings: []domain.Finding{
			{UUID: "it-f-ok-" + projectUUID, ProjectUUID: projectUUID, BOMUUID: newBOM, ComponentUUID: "it-c-ok-" + projectUUID, ComponentName: "a", ComponentVersion: "1.0.0", ComponentPurl: "pkg:npm/a@1.0.0", ComponentRelation: "direct", Delta: domain.DeltaNew, FoundAt: time.Now().UTC(), Vulnerability: domain.Vulnerability{ID: "CVE-2026-0001", Severity: "HIGH"}},
		},
		Edges: []domain.ComponentEdge{
			{ProjectUUID: projectUUID, BOMUUID: newBOM, ParentPurl: "pkg:npm/root@1.0.0", ChildPurl: "pkg:npm/a@1.0.0", Source: "sbom"},
		},
		Summary:              domain.ImportSummary{TotalComponents: 1, FindingsTotal: 1, BOMStatus: string(domain.BOMStatusActive)},
		FinalStatus:          domain.BOMStatusActive,
		SupersedePartialOnly: false,
	}
	if err := repo.FinalizeProcessedBOM(ctx, okInput); err != nil {
		t.Fatalf("finalize success path: %v", err)
	}

	var findingCount, edgeCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM findings WHERE bom_uuid=$1`, newBOM).Scan(&findingCount); err != nil {
		t.Fatalf("count findings: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM component_edges WHERE bom_uuid=$1`, newBOM).Scan(&edgeCount); err != nil {
		t.Fatalf("count edges: %v", err)
	}
	if findingCount != 1 || edgeCount != 1 {
		t.Fatalf("expected 1 finding and 1 edge, got findings=%d edges=%d", findingCount, edgeCount)
	}

	var oldStatus, newStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM boms WHERE uuid=$1`, oldBOM).Scan(&oldStatus); err != nil {
		t.Fatalf("old status: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM boms WHERE uuid=$1`, newBOM).Scan(&newStatus); err != nil {
		t.Fatalf("new status: %v", err)
	}
	if oldStatus != "SUPERSEDED" || newStatus != "ACTIVE" {
		t.Fatalf("unexpected statuses old=%s new=%s", oldStatus, newStatus)
	}
}

package service

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

type parityScanner struct{}

func (parityScanner) Scan(_ context.Context, _, name, _ string) (ScanResult, error) {
	if name == "errpkg" {
		return ScanResult{}, errors.New("datasource timeout")
	}
	return ScanResult{
		Vulnerabilities: []domain.Vulnerability{{
			ID:       "CVE-2026-9000",
			CVE:      "CVE-2026-9000",
			Severity: "HIGH",
		}},
	}, nil
}

func TestRepositoryParityFlowMemoryAndPostgres(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		stores := Stores{
			Projects:      repository.NewMemProjectRepo(),
			Branches:      repository.NewMemProjectBranchRepo(),
			BOMs:          repository.NewMemBOMRepo(),
			Components:    repository.NewMemComponentRepo(),
			Findings:      repository.NewMemFindingRepo(),
			AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
			Jobs:          repository.NewMemJobRepo(),
			Rules:         repository.NewMemRulesRepo(),
		}
		runParityFlow(t, stores)
	})

	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("TEST_PG_DSN")
		if dsn == "" {
			t.Skip("TEST_PG_DSN is not set")
		}
		ctx := context.Background()
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect postgres: %v", err)
		}
		defer pool.Close()

		if err := repository.Migrate(ctx, pool, log.New(io.Discard, "", 0)); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		_, _ = pool.Exec(ctx, `TRUNCATE TABLE analysis_audit, findings, components, jobs, boms, projects RESTART IDENTITY CASCADE`)

		stores := Stores{
			Projects:      repository.NewPgProjectRepo(pool),
			Branches:      repository.NewPgProjectBranchRepo(pool),
			BOMs:          repository.NewPgBOMRepo(pool),
			Components:    repository.NewPgComponentRepo(pool),
			Findings:      repository.NewPgFindingRepo(pool),
			AnalysisAudit: repository.NewPgAnalysisAuditRepo(pool),
			Jobs:          repository.NewPgJobRepo(pool),
			Rules:         repository.NewPgRulesRepo(pool),
		}
		runParityFlow(t, stores)
	})
}

func runParityFlow(t *testing.T, stores Stores) {
	t.Helper()
	ctx := context.Background()
	svc := New(stores, parityScanner{}, passRules{})

	projectUUID := "parity-project"
	if _, err := svc.CreateProject(ctx, domain.Project{
		UUID:      projectUUID,
		Name:      "parity",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}

	firstRaw := bomJSON(
		map[string]string{"name": "goodpkg", "version": "1.0.0", "purl": "pkg:npm/goodpkg@1.0.0"},
	)
	first, err := svc.UploadBOM(ctx, projectUUID, firstRaw)
	if err != nil {
		t.Fatalf("upload first: %v", err)
	}
	if _, err := svc.ProcessNextJob(ctx); err != nil {
		t.Fatalf("process first: %v", err)
	}
	active, err := stores.BOMs.GetActive(ctx, projectUUID)
	if err != nil {
		t.Fatalf("expected active bom after first upload: %v", err)
	}
	if active.UUID != first.BOMUUID {
		t.Fatalf("unexpected active bom uuid: got=%s want=%s", active.UUID, first.BOMUUID)
	}
	if len(active.Raw) == 0 {
		t.Fatalf("expected active BOM raw payload to be loaded")
	}
	if active.Summary == nil {
		t.Fatalf("expected active BOM summary to be loaded")
	}
	comps, err := svc.GetComponents(ctx, projectUUID)
	if err != nil || len(comps) != 1 {
		t.Fatalf("expected one component on current view, got=%d err=%v", len(comps), err)
	}

	if err := stores.Jobs.Create(ctx, domain.Job{
		UUID:            "parity-rescan",
		ProjectUUID:     projectUUID,
		BranchUUID:      first.BranchUUID,
		BOMUUID:         first.BOMUUID,
		PreviousBOMUUID: first.BOMUUID,
		Status:          domain.JobPending,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create rescan job: %v", err)
	}
	beforeFindings, _ := stores.Findings.ListByBOM(ctx, first.BOMUUID)
	if _, err := svc.ProcessNextJob(ctx); err != nil {
		t.Fatalf("process rescan: %v", err)
	}
	afterFindings, _ := stores.Findings.ListByBOM(ctx, first.BOMUUID)
	if len(beforeFindings) != len(afterFindings) {
		t.Fatalf("rescan should keep findings count stable, before=%d after=%d", len(beforeFindings), len(afterFindings))
	}

	secondRaw := bomJSON(
		map[string]string{"name": "okpkg", "version": "2.0.0", "purl": "pkg:npm/okpkg@2.0.0"},
		map[string]string{"name": "errpkg", "version": "2.0.0", "purl": "pkg:npm/errpkg@2.0.0"},
	)
	second, err := svc.UploadBOM(ctx, projectUUID, secondRaw)
	if err != nil {
		t.Fatalf("upload second: %v", err)
	}
	if _, err := svc.ProcessNextJob(ctx); err != nil {
		t.Fatalf("process second: %v", err)
	}
	secondBOM, err := stores.BOMs.GetByID(ctx, second.BOMUUID)
	if err != nil {
		t.Fatalf("get second bom: %v", err)
	}
	if secondBOM.Status != domain.BOMStatusPartial {
		t.Fatalf("expected second bom PARTIAL, got %s", secondBOM.Status)
	}
	if secondBOM.Summary == nil {
		t.Fatalf("expected get-by-id BOM summary to be loaded")
	}

	activeAfterPartial, err := stores.BOMs.GetActive(ctx, projectUUID)
	if err != nil {
		t.Fatalf("expected previous active bom to remain active after partial import: %v", err)
	}
	if activeAfterPartial.UUID != first.BOMUUID {
		t.Fatalf("expected active bom to stay on previous snapshot %s, got %s", first.BOMUUID, activeAfterPartial.UUID)
	}

	allBOMs, err := stores.BOMs.ListByProject(ctx, projectUUID)
	if err != nil {
		t.Fatalf("list boms: %v", err)
	}
	if len(allBOMs) != 2 {
		t.Fatalf("expected exactly 2 boms in history, got %d", len(allBOMs))
	}
	for _, b := range allBOMs {
		if b.Summary == nil {
			t.Fatalf("expected list-by-project BOM summary to be loaded for %s", b.UUID)
		}
	}
	jobs, err := stores.Jobs.ListByProject(ctx, projectUUID)
	if err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	foundDiffJob := false
	for _, j := range jobs {
		if j.BOMUUID == second.BOMUUID && j.PreviousBOMUUID == first.BOMUUID {
			foundDiffJob = true
			break
		}
	}
	if !foundDiffJob {
		t.Fatalf("expected second job to reference previous_bom_uuid=%s", first.BOMUUID)
	}
}

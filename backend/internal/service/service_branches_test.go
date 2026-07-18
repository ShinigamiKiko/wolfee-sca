package service

import (
	"context"
	"testing"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

type branchNoopScanner struct{}

func (branchNoopScanner) Scan(context.Context, string, string, string) (ScanResult, error) {
	return ScanResult{}, nil
}

func branchTestStores() Stores {
	return Stores{
		Projects:      repository.NewMemProjectRepo(),
		Branches:      repository.NewMemProjectBranchRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Edges:         repository.NewMemComponentEdgeRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
	}
}

func TestBranchUploadsKeepIndependentActiveBOMs(t *testing.T) {
	ctx := context.Background()
	stores := branchTestStores()
	svc := New(stores, branchNoopScanner{}, passRules{})

	project, err := svc.CreateProject(ctx, domain.Project{Name: "branch-isolation"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	feature, err := svc.CreateBranch(ctx, project.UUID, "feature/api")
	if err != nil {
		t.Fatalf("create feature branch: %v", err)
	}
	main, err := svc.ResolveBranch(ctx, project.UUID, "")
	if err != nil {
		t.Fatalf("resolve default branch: %v", err)
	}

	mainRaw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"main-dep","version":"1.0.0","purl":"pkg:npm/main-dep@1.0.0"}]}`)
	featureRaw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"feature-dep","version":"2.0.0","purl":"pkg:npm/feature-dep@2.0.0"}]}`)
	mainUpload, err := svc.UploadBOMToBranch(ctx, project.UUID, main.Name, mainRaw)
	if err != nil {
		t.Fatalf("upload main: %v", err)
	}
	featureUpload, err := svc.UploadBOMToBranch(ctx, project.UUID, feature.Name, featureRaw)
	if err != nil {
		t.Fatalf("upload feature: %v", err)
	}
	for i := 0; i < 2; i++ {
		processed, err := svc.ProcessNextJob(ctx)
		if err != nil || !processed {
			t.Fatalf("process job %d: processed=%v err=%v", i, processed, err)
		}
	}

	mainActive, err := stores.BOMs.GetActiveByBranch(ctx, project.UUID, main.UUID)
	if err != nil {
		t.Fatalf("main active BOM: %v", err)
	}
	featureActive, err := stores.BOMs.GetActiveByBranch(ctx, project.UUID, feature.UUID)
	if err != nil {
		t.Fatalf("feature active BOM: %v", err)
	}
	if mainActive.UUID != mainUpload.BOMUUID || featureActive.UUID != featureUpload.BOMUUID {
		t.Fatalf("active BOM mismatch: main=%s feature=%s", mainActive.UUID, featureActive.UUID)
	}
	if mainActive.UUID == featureActive.UUID {
		t.Fatal("branches unexpectedly share an active BOM")
	}

	mainComponents, err := svc.GetComponentsForBranch(ctx, project.UUID, main.Name)
	if err != nil || len(mainComponents) != 1 || mainComponents[0].Name != "main-dep" {
		t.Fatalf("unexpected main components: %+v err=%v", mainComponents, err)
	}
	featureComponents, err := svc.GetComponentsForBranch(ctx, project.UUID, feature.Name)
	if err != nil || len(featureComponents) != 1 || featureComponents[0].Name != "feature-dep" {
		t.Fatalf("unexpected feature components: %+v err=%v", featureComponents, err)
	}
}

func TestGetOrCreateBranchIsIdempotent(t *testing.T) {
	ctx := context.Background()
	svc := New(branchTestStores(), branchNoopScanner{}, passRules{})
	project, err := svc.CreateProject(ctx, domain.Project{Name: "branch-idempotency"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	first, created, err := svc.GetOrCreateBranch(ctx, project.UUID, "release/1.0")
	if err != nil || !created {
		t.Fatalf("first get-or-create: created=%v err=%v", created, err)
	}
	second, created, err := svc.GetOrCreateBranch(ctx, project.UUID, "release/1.0")
	if err != nil || created || second.UUID != first.UUID {
		t.Fatalf("second get-or-create: first=%s second=%s created=%v err=%v", first.UUID, second.UUID, created, err)
	}
}

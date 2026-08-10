package service

import (
	"context"
	"fmt"
	"testing"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

type atomicJobRepoMock struct {
	*repository.MemJobRepo
	called bool
	last   repository.FinalizeProcessedBOMInput
}

func (m *atomicJobRepoMock) FinalizeProcessedBOM(_ context.Context, in repository.FinalizeProcessedBOMInput) error {
	m.called = true
	m.last = in
	return nil
}

func TestFinalizeProcessedJobUsesAtomicFinalizerWhenAvailable(t *testing.T) {
	jobs := &atomicJobRepoMock{MemJobRepo: repository.NewMemJobRepo()}
	stores := Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Edges:         repository.NewMemComponentEdgeRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          jobs,
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := New(stores, fakeScanner{}, passRules{})

	job := &domain.Job{UUID: "job-uuid-12345678", ProjectUUID: "proj-1", BOMUUID: "bom-1"}
	err := svc.finalizeProcessedJob(
		context.Background(),
		job,
		time.Now(),
		nil, nil, nil, map[string]domain.Finding{},
		// totals, parsed, skipped, unknown, scanFailed, systemPackages
		0, 0, 0, 0, 0, 0,
		"scanner",
		false,
		0, 0, 0, 0, 0,
		map[string]int{},
		func(err error) error { return err },
		func(domain.BOMStatus) {},
	)
	if err != nil {
		t.Fatalf("finalizeProcessedJob returned error: %v", err)
	}
	if !jobs.called {
		t.Fatalf("expected atomic finalizer to be used")
	}
	if jobs.last.ProjectUUID != "proj-1" || jobs.last.BOMUUID != "bom-1" {
		t.Fatalf("unexpected finalize payload: %+v", jobs.last)
	}
}

type failOnSaveComponentRepo struct{ *repository.MemComponentRepo }

func (r *failOnSaveComponentRepo) SaveBatch(context.Context, []domain.Component) error {
	return fmt.Errorf("components SaveBatch should not be called on atomic path")
}

type failOnSaveFindingRepo struct{ *repository.MemFindingRepo }

func (r *failOnSaveFindingRepo) SaveBatch(context.Context, []domain.Finding) error {
	return fmt.Errorf("findings SaveBatch should not be called on atomic path")
}

func TestFinalizeProcessedJobAtomicPathSkipsNonAtomicRepos(t *testing.T) {
	jobs := &atomicJobRepoMock{MemJobRepo: repository.NewMemJobRepo()}
	stores := Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    &failOnSaveComponentRepo{MemComponentRepo: repository.NewMemComponentRepo()},
		Edges:         repository.NewMemComponentEdgeRepo(),
		Findings:      &failOnSaveFindingRepo{MemFindingRepo: repository.NewMemFindingRepo()},
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          jobs,
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := New(stores, fakeScanner{}, passRules{})

	job := &domain.Job{UUID: "job-uuid-12345678", ProjectUUID: "proj-1", BOMUUID: "bom-1"}
	err := svc.finalizeProcessedJob(
		context.Background(),
		job,
		time.Now(),
		[]domain.Component{{UUID: "c1", ProjectUUID: "proj-1", BOMUUID: "bom-1", Name: "x", Version: "1.0.0"}},
		[]domain.Finding{{UUID: "f1", ProjectUUID: "proj-1", BOMUUID: "bom-1", ComponentUUID: "c1", FoundAt: time.Now().UTC()}},
		nil,
		map[string]domain.Finding{},
		1, 1, 0, 0, 0, 0,
		"scanner",
		false,
		1, 0, 0, 1, 0,
		map[string]int{},
		func(err error) error { return err },
		func(domain.BOMStatus) {},
	)
	if err != nil {
		t.Fatalf("atomic path unexpectedly failed: %v", err)
	}
	if !jobs.called {
		t.Fatalf("expected atomic finalizer to be used")
	}
}

func TestFinalizeProcessedJobFallbackPersistsFindings(t *testing.T) {
	stores := Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Edges:         repository.NewMemComponentEdgeRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
	}
	svc := New(stores, fakeScanner{}, passRules{})

	job := &domain.Job{UUID: "job-uuid-12345678", ProjectUUID: "proj-1", BOMUUID: "bom-1"}
	err := svc.finalizeProcessedJob(
		context.Background(),
		job,
		time.Now(),
		[]domain.Component{{UUID: "c1", ProjectUUID: "proj-1", BOMUUID: "bom-1", Name: "x", Version: "1.0.0", Purl: "pkg:npm/x@1.0.0"}},
		[]domain.Finding{{UUID: "f1", ProjectUUID: "proj-1", BOMUUID: "bom-1", ComponentUUID: "c1", FoundAt: time.Now().UTC()}},
		nil,
		map[string]domain.Finding{},
		1, 1, 0, 0, 0, 0,
		"scanner",
		false,
		1, 0, 0, 1, 0,
		map[string]int{},
		func(err error) error { return err },
		func(domain.BOMStatus) {},
	)
	if err != nil {
		t.Fatalf("fallback finalize failed: %v", err)
	}

	findings, err := stores.Findings.ListByBOM(context.Background(), "bom-1")
	if err != nil {
		t.Fatalf("list findings failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding persisted in fallback path, got %d", len(findings))
	}
}

package service

import (
	"context"
	"fmt"
	"testing"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

func TestUploadBOMPendingLimitDefault(t *testing.T) {
	t.Setenv("MAX_PENDING_SCANS_PER_PROJECT", "")

	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "pl-default")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		return ScanResult{}, nil
	}}, passRules{})

	for i := 0; i < 20; i++ {
		raw := bomJSON(map[string]string{
			"name":    "pkg",
			"version": fmt.Sprintf("1.0.%d", i),
			"purl":    fmt.Sprintf("pkg:npm/pkg@1.0.%d", i),
		})
		if _, err := svc.UploadBOM(context.Background(), "pl-default", raw); err != nil {
			t.Fatalf("upload #%d failed unexpectedly: %v", i+1, err)
		}
	}

	raw := bomJSON(map[string]string{"name": "pkg", "version": "1.0.z", "purl": "pkg:npm/pkg@1.0.z"})
	if _, err := svc.UploadBOM(context.Background(), "pl-default", raw); err == nil {
		t.Fatalf("expected 21st upload to fail because pending limit is 20")
	}
}

func TestUploadBOMPendingLimitFromEnv(t *testing.T) {
	t.Setenv("MAX_PENDING_SCANS_PER_PROJECT", "2")

	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "pl-env")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		return ScanResult{}, nil
	}}, passRules{})

	raw1 := bomJSON(map[string]string{"name": "pkg", "version": "1.0.0", "purl": "pkg:npm/pkg@1.0.0"})
	raw2 := bomJSON(map[string]string{"name": "pkg", "version": "1.0.1", "purl": "pkg:npm/pkg@1.0.1"})
	raw3 := bomJSON(map[string]string{"name": "pkg", "version": "1.0.2", "purl": "pkg:npm/pkg@1.0.2"})
	if _, err := svc.UploadBOM(context.Background(), "pl-env", raw1); err != nil {
		t.Fatalf("upload #1 failed unexpectedly: %v", err)
	}
	if _, err := svc.UploadBOM(context.Background(), "pl-env", raw2); err != nil {
		t.Fatalf("upload #2 failed unexpectedly: %v", err)
	}

	if _, err := svc.UploadBOM(context.Background(), "pl-env", raw3); err == nil {
		t.Fatalf("expected upload #3 to fail because pending limit is 2")
	}

	jobs, err := stores.Jobs.ListByProject(context.Background(), "pl-env")
	if err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	if err := stores.Jobs.UpdateStatus(context.Background(), jobs[0].UUID, domain.JobDone, ""); err != nil {
		t.Fatalf("update job status: %v", err)
	}

	if _, err := svc.UploadBOM(context.Background(), "pl-env", raw3); err != nil {
		t.Fatalf("expected upload after a finished job to pass: %v", err)
	}
}

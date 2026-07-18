package service

import (
	"context"
	"sync"
	"testing"

	"sca-go/internal/domain"
	"sca-go/internal/notify"
	"sca-go/internal/repository"
)

type stubNotifier struct {
	mu  sync.Mutex
	got []notify.ScanReport
}

func (s *stubNotifier) SendScanReport(_ context.Context, r notify.ScanReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, r)
	return nil
}

func TestNotifyScanComplete(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	svc := New(stores, NewScannerAdapter(), NewRulesEngineAdapter())

	if err := stores.Projects.Create(context.Background(), domain.Project{UUID: "p1", Name: "acme-api"}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	stub := &stubNotifier{}
	svc.SetNotifier(stub)

	job := &domain.Job{UUID: "j1", ProjectUUID: "p1", BOMUUID: "b1"}
	findings := []domain.Finding{
		{ComponentName: "axios", ComponentVersion: "0.19.0", Gate: "pass",
			Vulnerability: domain.Vulnerability{ID: "CVE-HIGH", Severity: "HIGH"}},
		{ComponentName: "lodash", ComponentVersion: "4.17.20", Gate: "block", Delta: domain.DeltaNew,
			Vulnerability: domain.Vulnerability{ID: "CVE-CRIT", Severity: "CRITICAL"}},
		{ComponentName: "quiet", Suppressed: true,
			Vulnerability: domain.Vulnerability{ID: "CVE-SUP", Severity: "CRITICAL"}},
		{ComponentName: "gone", Delta: domain.DeltaFixed,
			Vulnerability: domain.Vulnerability{ID: "CVE-FIXED", Severity: "CRITICAL"}},
	}
	summary := domain.ImportSummary{CriticalCount: 1, NewFindings: 2}

	svc.notifyScanComplete(job, findings, summary)
	if !svc.DrainBackground(2e9) {
		t.Fatalf("background notify did not drain")
	}

	if len(stub.got) != 1 {
		t.Fatalf("expected 1 report, got %d", len(stub.got))
	}
	r := stub.got[0]
	if r.ProjectName != "acme-api" {
		t.Fatalf("project name not resolved: %q", r.ProjectName)
	}
	if r.Gate != "block" {
		t.Fatalf("gate should be block, got %q", r.Gate)
	}
	if r.Summary.CriticalCount != 1 || r.Summary.NewFindings != 2 {
		t.Fatalf("summary not passed through: %+v", r.Summary)
	}
	if r.TotalFindings != 2 || len(r.Findings) != 2 {
		t.Fatalf("expected 2 active findings, got total=%d list=%d", r.TotalFindings, len(r.Findings))
	}
	if r.Findings[0].ID != "CVE-CRIT" || !r.Findings[0].New {
		t.Fatalf("critical NEW finding should sort first: %+v", r.Findings[0])
	}
}

func TestNotifyScanComplete_NoNotifierIsNoop(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	svc := New(stores, NewScannerAdapter(), NewRulesEngineAdapter())
	svc.notifyScanComplete(&domain.Job{ProjectUUID: "x"}, nil, domain.ImportSummary{})
	if !svc.DrainBackground(1e9) {
		t.Fatalf("drain failed")
	}
}

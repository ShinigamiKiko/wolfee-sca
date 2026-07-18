package service

import (
	"context"
	"testing"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

func TestBranchQualityGateIsolatesActiveBOMByBranch(t *testing.T) {
	ctx := context.Background()
	stores := newTestStores(repository.NewMemRulesRepo())
	stores.Branches = repository.NewMemProjectBranchRepo()
	seedProject(t, stores, "project-gate")
	now := time.Now().UTC()
	for _, branch := range []domain.ProjectBranch{
		{UUID: "branch-a", ProjectUUID: "project-gate", Name: "MR-17", IsDefault: true, CreatedAt: now, LastActivityAt: now},
		{UUID: "branch-b", ProjectUUID: "project-gate", Name: "master", CreatedAt: now, LastActivityAt: now},
	} {
		if err := stores.Branches.Create(ctx, branch); err != nil {
			t.Fatalf("create branch: %v", err)
		}
	}
	for _, bom := range []domain.BOM{
		{UUID: "bom-a", ProjectUUID: "project-gate", BranchUUID: "branch-a", Status: domain.BOMStatusActive, UploadedAt: now},
		{UUID: "bom-b", ProjectUUID: "project-gate", BranchUUID: "branch-b", Status: domain.BOMStatusActive, UploadedAt: now},
	} {
		if err := stores.BOMs.Save(ctx, bom); err != nil {
			t.Fatalf("save bom: %v", err)
		}
	}
	if err := stores.Findings.SaveBatch(ctx, []domain.Finding{
		{UUID: "finding-a1", ProjectUUID: "project-gate", BOMUUID: "bom-a", ComponentName: "axios", ComponentVersion: "0.19.0", Vulnerability: domain.Vulnerability{ID: "CVE-CRIT-HIGH", CVE: "CVE-CRIT-HIGH", Severity: "CRITICAL", CVSS3: 9.5}, Gate: "block", PolicyAction: "block", PolicyWhy: "critical threshold", FoundAt: now},
		{UUID: "finding-a2", ProjectUUID: "project-gate", BOMUUID: "bom-a", ComponentName: "crypto", ComponentVersion: "1.0.0", Vulnerability: domain.Vulnerability{ID: "CVE-CRIT-LOW", Severity: "CRITICAL", CVSS3: 8.0}, Gate: "pass", PolicyAction: "allow", FoundAt: now},
		{UUID: "finding-a3", ProjectUUID: "project-gate", BOMUUID: "bom-a", ComponentName: "parser", ComponentVersion: "2.0.0", Vulnerability: domain.Vulnerability{ID: "CVE-HIGH", Severity: "HIGH", CVSS4: 9.8}, Gate: "block", PolicyAction: "block", PolicyWhy: "policy matched", FoundAt: now},
		{UUID: "finding-b", ProjectUUID: "project-gate", BOMUUID: "bom-b", ComponentName: "safe", ComponentVersion: "1.0.0", Vulnerability: domain.Vulnerability{ID: "CVE-PASS", Severity: "LOW", CVSS3: 3.1}, Gate: "pass", FoundAt: now},
	}); err != nil {
		t.Fatalf("save findings: %v", err)
	}

	svc := New(stores, fakeScanner{}, passRules{})
	blocked, err := svc.GetBranchQualityGate(ctx, "project-gate", "MR-17")
	if err != nil {
		t.Fatalf("get blocked gate: %v", err)
	}
	if blocked.Gate != "block" || blocked.Pipeline != "failed" || blocked.BlockingFindings != 2 || blocked.FindingsTotal != 3 {
		t.Fatalf("unexpected blocked gate: %+v", blocked)
	}
	if len(blocked.Blockers) != 2 {
		t.Fatalf("unexpected blockers: %+v", blocked.Blockers)
	}
	wantOrder := []string{"CVE-CRIT-HIGH", "CVE-CRIT-LOW", "CVE-HIGH"}
	for i, want := range wantOrder {
		if blocked.Findings[i].VulnerabilityID != want {
			t.Fatalf("finding order[%d]=%q, want %q: %+v", i, blocked.Findings[i].VulnerabilityID, want, blocked.Findings)
		}
	}
	if blocked.Findings[0].CVSS != 9.5 || blocked.Findings[0].PolicyWhy != "critical threshold" {
		t.Fatalf("missing CVSS/policy details: %+v", blocked.Findings[0])
	}
	if blocked.Findings[0].BranchUUID != "branch-a" || blocked.Findings[0].BranchName != "MR-17" {
		t.Fatalf("missing branch identity: %+v", blocked.Findings[0])
	}

	passed, err := svc.GetBranchQualityGate(ctx, "project-gate", "master")
	if err != nil {
		t.Fatalf("get passed gate: %v", err)
	}
	if passed.Gate != "pass" || passed.Pipeline != "passed" || passed.BlockingFindings != 0 || passed.FindingsTotal != 1 {
		t.Fatalf("unexpected passed gate: %+v", passed)
	}
}

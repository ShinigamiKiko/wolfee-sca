package service

import (
	"context"
	"testing"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

func imageGateStores(t *testing.T, projectUUID string) Stores {
	t.Helper()
	stores := newTestStores(repository.NewMemRulesRepo())
	stores.Branches = repository.NewMemProjectBranchRepo()
	stores.ImageScans = repository.NewMemImageScanRepo()
	seedProject(t, stores, projectUUID)
	now := time.Now().UTC()
	branch := domain.ProjectBranch{
		UUID: "branch-main", ProjectUUID: projectUUID, Name: "main",
		IsDefault: true, CreatedAt: now, LastActivityAt: now,
	}
	if err := stores.Branches.Create(context.Background(), branch); err != nil {
		t.Fatalf("create branch: %v", err)
	}
	return stores
}

func criticalImageScan(projectUUID string) domain.ImageScan {
	return domain.ImageScan{
		ProjectUUID: projectUUID,
		// On input the field carries a branch ref, exactly as the upload
		// handler passes it; the service resolves it to a UUID.
		BranchUUID: "main",
		Image:      "registry.local/api:1.4.0",
		Scanner:     "trivy",
		Vulnerabilities: []domain.ImageVuln{
			{ID: "CVE-2024-CRIT", CVE: "CVE-2024-CRIT", Severity: "CRITICAL", PkgName: "openssl", PkgVersion: "1.1.1n"},
			{ID: "CVE-2024-LOW", CVE: "CVE-2024-LOW", Severity: "LOW", PkgName: "zlib", PkgVersion: "1.2.11"},
		},
	}
}

func TestSaveImageScanEvaluatesQualityGate(t *testing.T) {
	ctx := context.Background()
	stores := imageGateStores(t, "project-image")
	svc := New(stores, fakeScanner{}, NewRulesEngineAdapter())

	saved, err := svc.SaveImageScan(ctx, criticalImageScan("project-image"))
	if err != nil {
		t.Fatalf("save image scan: %v", err)
	}
	if saved.Gate != "block" {
		t.Fatalf("scan gate = %q, want block (default thresholds allow zero criticals)", saved.Gate)
	}
	if saved.BlockingVulns != 1 {
		t.Fatalf("blocking vulns = %d, want 1", saved.BlockingVulns)
	}
	if saved.Vulnerabilities[0].Gate != "block" || saved.Vulnerabilities[0].PolicyWhy == "" {
		t.Fatalf("critical finding is not marked as blocking: %+v", saved.Vulnerabilities[0])
	}
	// Thresholds are evaluated per package, so a clean package next to a
	// blocking one must stay green — same semantics as SBOM components.
	if saved.Vulnerabilities[1].Gate != "pass" {
		t.Fatalf("low finding on another package should pass: %+v", saved.Vulnerabilities[1])
	}
}

func TestSaveImageScanHonoursTriageSuppressions(t *testing.T) {
	ctx := context.Background()
	stores := imageGateStores(t, "project-image")
	cfg := domain.DefaultRulesConfig()
	cfg.Ignores = []domain.IgnoreEntry{{VulnID: "CVE-2024-CRIT", Action: "ignore", Note: "accepted risk"}}
	if err := stores.Rules.SaveForProject(ctx, "project-image", cfg); err != nil {
		t.Fatalf("save project rules: %v", err)
	}
	svc := New(stores, fakeScanner{}, NewRulesEngineAdapter())

	saved, err := svc.SaveImageScan(ctx, criticalImageScan("project-image"))
	if err != nil {
		t.Fatalf("save image scan: %v", err)
	}
	if !saved.Vulnerabilities[0].Suppressed {
		t.Fatalf("suppressed CVE not marked: %+v", saved.Vulnerabilities[0])
	}
	if saved.Gate != "pass" || saved.BlockingVulns != 0 {
		t.Fatalf("a triaged CVE must not block the image: gate=%q blocking=%d", saved.Gate, saved.BlockingVulns)
	}
}

func TestBranchQualityGateCountsNewestImageOnly(t *testing.T) {
	ctx := context.Background()
	stores := imageGateStores(t, "project-image")
	now := time.Now().UTC()
	if err := stores.BOMs.Save(ctx, domain.BOM{
		UUID: "bom-1", ProjectUUID: "project-image", BranchUUID: "branch-main",
		Status: domain.BOMStatusActive, UploadedAt: now,
	}); err != nil {
		t.Fatalf("save bom: %v", err)
	}

	// Same image, rebuilt and re-uploaded: the old blocking report is history.
	older := domain.ImageScan{
		UUID: "img-old", ProjectUUID: "project-image", BranchUUID: "branch-main",
		Image: "registry.local/api:1.4.0", UploadedAt: now.Add(-2 * time.Hour),
		Gate: "block", BlockingVulns: 1, Counts: domain.ImageScanCounts{Critical: 1, Total: 1},
		Vulnerabilities: []domain.ImageVuln{{ID: "CVE-OLD", Severity: "CRITICAL", Gate: "block", PkgName: "openssl"}},
	}
	newer := domain.ImageScan{
		UUID: "img-new", ProjectUUID: "project-image", BranchUUID: "branch-main",
		Image: "registry.local/api:1.4.0", UploadedAt: now,
		Gate: "pass", Counts: domain.ImageScanCounts{Low: 2, Total: 2},
	}
	for _, scan := range []domain.ImageScan{older, newer} {
		if err := stores.ImageScans.Save(ctx, scan); err != nil {
			t.Fatalf("save image scan: %v", err)
		}
	}

	svc := New(stores, fakeScanner{}, NewRulesEngineAdapter())
	gate, err := svc.GetBranchQualityGate(ctx, "project-image", "main")
	if err != nil {
		t.Fatalf("branch gate: %v", err)
	}
	if gate.Gate != "pass" {
		t.Fatalf("superseded image report must not keep the branch red: %+v", gate)
	}
	if gate.ImageScans != 1 || gate.ImageVulnsTotal != 2 {
		t.Fatalf("image totals = %d scans / %d vulns, want 1 / 2", gate.ImageScans, gate.ImageVulnsTotal)
	}
	if gate.Low != 2 {
		t.Fatalf("image severities must fold into the branch counts: %+v", gate)
	}
}

func TestBranchQualityGateBlocksOnImageFinding(t *testing.T) {
	ctx := context.Background()
	stores := imageGateStores(t, "project-image")
	now := time.Now().UTC()
	if err := stores.BOMs.Save(ctx, domain.BOM{
		UUID: "bom-1", ProjectUUID: "project-image", BranchUUID: "branch-main",
		Status: domain.BOMStatusActive, UploadedAt: now,
	}); err != nil {
		t.Fatalf("save bom: %v", err)
	}
	if err := stores.ImageScans.Save(ctx, domain.ImageScan{
		UUID: "img-block", ProjectUUID: "project-image", BranchUUID: "branch-main",
		Image: "registry.local/api:1.5.0", UploadedAt: now,
		Gate: "block", BlockingVulns: 1, Counts: domain.ImageScanCounts{Critical: 1, Total: 1},
		Vulnerabilities: []domain.ImageVuln{{
			ID: "CVE-2024-CRIT", Severity: "CRITICAL", PkgName: "openssl", PkgVersion: "1.1.1n",
			Gate: "block", PolicyWhy: "critical threshold exceeded",
		}},
	}); err != nil {
		t.Fatalf("save image scan: %v", err)
	}

	svc := New(stores, fakeScanner{}, NewRulesEngineAdapter())
	gate, err := svc.GetBranchQualityGate(ctx, "project-image", "main")
	if err != nil {
		t.Fatalf("branch gate: %v", err)
	}
	if gate.Gate != "block" || gate.Pipeline != "failed" {
		t.Fatalf("image finding must fail the branch gate: %+v", gate)
	}
	if gate.ImageBlockingVulns != 1 || len(gate.Blockers) != 1 {
		t.Fatalf("expected one image blocker: %+v", gate.Blockers)
	}
	blocker := gate.Blockers[0]
	if blocker.Source != "image" || blocker.Image != "registry.local/api:1.5.0" {
		t.Fatalf("blocker must name its image: %+v", blocker)
	}
	if blocker.ComponentName != "openssl" || blocker.VulnerabilityID != "CVE-2024-CRIT" {
		t.Fatalf("blocker lost its package identity: %+v", blocker)
	}
}

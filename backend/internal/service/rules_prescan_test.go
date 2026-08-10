package service

import (
	"testing"

	"sca-go/internal/domain"
)

// Triage stores the package name alongside the vulnerability ID. Matching the
// package alone used to skip the whole component, which dropped its remaining
// vulnerabilities and re-labelled them "fixed in current BOM" on the next scan.
func TestEvaluatePreScan_TriagedVulnDoesNotSkipThePackage(t *testing.T) {
	engine := NewRulesEngineAdapter()
	cfg := domain.RulesConfig{Ignores: []domain.IgnoreEntry{
		{ID: "2.2.0", VulnID: "CVE-2022-28347", Sub: "django", Action: "ignore", Note: "accepted"},
	}}

	got := engine.EvaluatePreScan("django", cfg)
	if got.ScanSkipped {
		t.Fatal("a per-vulnerability triage entry must not stop the package from being scanned")
	}
	if got.FinalAction != "allow" {
		t.Fatalf("FinalAction = %q, want allow — suppression happens per finding after the scan", got.FinalAction)
	}
}

func TestEvaluatePreScan_PackageLevelIgnoreStillSkips(t *testing.T) {
	engine := NewRulesEngineAdapter()
	cfg := domain.RulesConfig{Ignores: []domain.IgnoreEntry{
		{ID: "internal-lib", Sub: "internal-lib", Action: "ignore", Note: "vendored, scanned elsewhere"},
	}}

	got := engine.EvaluatePreScan("internal-lib", cfg)
	if !got.ScanSkipped {
		t.Fatal("an ignore entry without a vulnerability ID is a package-level rule and must still skip the scan")
	}
}

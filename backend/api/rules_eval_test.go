package api

import (
	"testing"

	"sca-go/internal/domain"
	"sca-go/internal/modules"
)

func TestIgnoreRuleSkipsScan(t *testing.T) {
	cfg := domain.RulesConfig{
		Ignores: []domain.IgnoreEntry{
			{ID: "evil-pkg", Action: "ignore", Scope: "все проекты"},
		},
		Thresholds: domain.Thresholds{Crit: 0, High: 3, Med: 10, Epss: 7, Kev: true, Toxic: true, Poc: true},
	}

	meta := evaluatePreScanFromDomain("evil-pkg", cfg)
	if !meta.ScanSkipped {
		t.Error("expected scan to be skipped for ignored package")
	}
	if meta.FinalAction != "ignore" {
		t.Errorf("expected finalAction=ignore, got %q", meta.FinalAction)
	}
}

func TestCriticalThresholdBlocks(t *testing.T) {
	cfg := domain.RulesConfig{
		Thresholds: domain.Thresholds{
			Crit: 0, High: 3, Med: 10, Epss: 7,
			Kev: true, Toxic: true, Poc: true,
		},
	}

	result := &modules.ScanResult{
		Summary: modules.ScanSummary{CRITICAL: 1},
	}

	base := evaluatePreScanFromDomain("some-pkg", cfg)
	meta := applyPostScanFromDomain(result, cfg, base)
	gate := resolveGateFromDomain(meta)

	if gate.Gate != "block" {
		t.Errorf("expected gate=block, got %q", gate.Gate)
	}
	if gate.Pipeline != "failed" {
		t.Errorf("expected pipeline=failed, got %q", gate.Pipeline)
	}
}

func TestResolveGate_BlockAndPass(t *testing.T) {
	blocked := resolveGateFromDomain(domain.GateResult{
		FinalAction: "block",
		Reasons:     []string{"critical threshold exceeded: 1 > 0"},
	})
	if blocked.Gate != "block" {
		t.Errorf("expected gate=block, got %q", blocked.Gate)
	}
	if blocked.Pipeline != "failed" {
		t.Errorf("expected pipeline=failed, got %q", blocked.Pipeline)
	}
	if blocked.Why == "" {
		t.Error("expected non-empty Why for blocked gate")
	}

	passed := resolveGateFromDomain(domain.GateResult{FinalAction: "warn"})
	if passed.Gate != "pass" {
		t.Errorf("expected gate=pass, got %q", passed.Gate)
	}
	if passed.Pipeline != "passed" {
		t.Errorf("expected pipeline=passed, got %q", passed.Pipeline)
	}
}

func TestMaxDomainAction(t *testing.T) {
	cases := []struct{ a, b, want string }{
		{"allow", "warn", "warn"},
		{"warn", "block", "block"},
		{"block", "allow", "block"},
		{"ignore", "warn", "warn"},
		{"block", "block", "block"},
	}
	for _, c := range cases {
		got := maxDomainAction(c.a, c.b)
		if got != c.want {
			t.Errorf("maxDomainAction(%q, %q) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
}

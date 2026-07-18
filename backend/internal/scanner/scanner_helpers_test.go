package scanner

import (
	"testing"

	"sca-go/internal/modules"
)

func TestStripMalwareVulns(t *testing.T) {
	in := []modules.Vuln{
		{ID: "MAL-2025-47197", Summary: "Malicious code in ngx-bootstrap"},
		{ID: "GHSA-6m4g-vm7c-f8w6", Aliases: []string{"MAL-2025-47197"}, Summary: "GHSA mirror of malware", Severity: "CRITICAL"},
		{ID: "CVE-2024-1234", CVE: "CVE-2024-1234", Severity: "HIGH"},
		{ID: "  mal-2025-99999 "},
		{ID: ""},
	}

	out := stripMalwareVulns(in)
	if len(out) != 3 {
		t.Fatalf("want 3 surviving vulns, got %d: %+v", len(out), out)
	}
	if out[0].ID != "GHSA-6m4g-vm7c-f8w6" {
		t.Errorf("GHSA mirror must survive, got %q", out[0].ID)
	}
	if out[1].ID != "CVE-2024-1234" {
		t.Errorf("CVE must survive, got %q", out[1].ID)
	}
	if out[2].ID != "" {
		t.Errorf("empty-id record must survive, got %q", out[2].ID)
	}
}

func TestStripMalwareVulns_EmptyInput(t *testing.T) {
	if got := stripMalwareVulns(nil); got != nil && len(got) != 0 {
		t.Errorf("nil input must return empty result, got %+v", got)
	}
	if got := stripMalwareVulns([]modules.Vuln{}); len(got) != 0 {
		t.Errorf("empty input must return empty, got %+v", got)
	}
}

func TestPromoteMalwareAliases(t *testing.T) {
	tests := []struct {
		name    string
		in      modules.EnrichedVuln
		wantMal bool
		wantRef string
		wantSev string
	}{
		{
			name:    "GHSA with MAL alias and unknown severity is promoted to CRITICAL",
			in:      modules.EnrichedVuln{Vuln: modules.Vuln{ID: "GHSA-xxxx", Aliases: []string{"MAL-2025-1"}, Severity: "UNKNOWN"}},
			wantMal: true,
			wantRef: "MAL-2025-1",
			wantSev: "CRITICAL",
		},
		{
			name:    "GHSA with MAL alias keeps explicit HIGH severity",
			in:      modules.EnrichedVuln{Vuln: modules.Vuln{ID: "GHSA-xxxx", Aliases: []string{"MAL-2025-2"}, Severity: "HIGH"}},
			wantMal: true,
			wantRef: "MAL-2025-2",
			wantSev: "HIGH",
		},
		{
			name:    "GHSA without any MAL alias is left alone",
			in:      modules.EnrichedVuln{Vuln: modules.Vuln{ID: "GHSA-xxxx", Aliases: []string{"CVE-2024-1"}, Severity: "MEDIUM"}},
			wantMal: false,
			wantRef: "",
			wantSev: "MEDIUM",
		},
		{
			name:    "Whitespace + mixed case MAL alias is recognised",
			in:      modules.EnrichedVuln{Vuln: modules.Vuln{ID: "GHSA-xxxx", Aliases: []string{"  mal-2025-99 "}, Severity: ""}},
			wantMal: true,
			wantRef: "mal-2025-99",
			wantSev: "CRITICAL",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := tt.in
			promoteMalwareAliases(&ev)
			if ev.IsMalware != tt.wantMal {
				t.Errorf("IsMalware = %v, want %v", ev.IsMalware, tt.wantMal)
			}
			if ev.MalwareRef != tt.wantRef {
				t.Errorf("MalwareRef = %q, want %q", ev.MalwareRef, tt.wantRef)
			}
			if ev.Severity != tt.wantSev {
				t.Errorf("Severity = %q, want %q", ev.Severity, tt.wantSev)
			}
		})
	}
}

func TestPromoteMalwareAliases_NilSafe(t *testing.T) {
	promoteMalwareAliases(nil)
}

func TestPromoteGitHubMalwareAdvisory(t *testing.T) {
	ev := modules.EnrichedVuln{Vuln: modules.Vuln{ID: "GHSA-xxxx", Severity: "HIGH"}}
	adv := &modules.GitHubAdvisory{
		Vuln:         modules.Vuln{ID: "GHSA-xxxx"},
		AdvisoryType: "malware",
	}

	promoteGitHubMalwareAdvisory(&ev, adv)

	if !ev.IsMalware {
		t.Fatal("expected GHSA malware advisory to mark vuln as malware")
	}
	if ev.MalwareRef != "https://github.com/advisories/GHSA-xxxx" {
		t.Fatalf("unexpected malware ref: %q", ev.MalwareRef)
	}
	if ev.Severity != "HIGH" {
		t.Fatalf("explicit severity should be preserved, got %q", ev.Severity)
	}
}

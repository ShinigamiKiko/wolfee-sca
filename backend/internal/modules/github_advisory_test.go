package modules

import "testing"

func TestMergeWithGitHubAdvisoryFillsMissingFields(t *testing.T) {
	base := Vuln{ID: "GHSA-1", Severity: "UNKNOWN", Aliases: []string{"GHSA-1"}}
	adv := &GitHubAdvisory{Vuln: Vuln{
		ID: "GHSA-1", CVE: "CVE-2024-1111", Severity: "CRITICAL", Summary: "sum", Details: "details",
		Published: "2024-01-01T00:00:00Z", Fix: "1.2.3", Aliases: []string{"CVE-2024-1111"}, Refs: []string{"https://github.com/advisories/GHSA-1"},
		Functions: []string{"merge()"},
	}}

	got := MergeWithGitHubAdvisory(base, adv)
	if got.CVE != "CVE-2024-1111" || got.Severity != "CRITICAL" || got.Fix != "1.2.3" {
		t.Fatalf("unexpected merged fields: %+v", got)
	}
	if len(got.Functions) != 1 || got.Functions[0] != "merge()" {
		t.Fatalf("expected function hints from advisory, got %+v", got.Functions)
	}
}

func TestGitHubAdvisoryIsMalware(t *testing.T) {
	if (&GitHubAdvisory{AdvisoryType: "malware"}).IsMalware() != true {
		t.Fatal("expected malware advisory type to be detected")
	}
	if (&GitHubAdvisory{AdvisoryType: "vulnerability"}).IsMalware() != false {
		t.Fatal("expected vulnerability advisory type to stay false")
	}
}

package modules

import "testing"

func TestVersionSatisfiesRange(t *testing.T) {
	tests := []struct {
		version string
		range_  string
		want    bool
	}{
		{"4.18.1", "<4.17.19", false},
		{"4.18.1", ">=4.17.0 <4.19.0", true},
		{"4.1.4", ">=0.34.0 <1.6.1", false},
		{"1.8.3", ">=1.0.0 <1.8.4", true},
		{"1.8.4", ">=1.0.0 <1.8.4", false},
		{"10.0.8", ">=9.2.0 <9.14.3 || >=10.0.0 <10.0.6", false},
		{"10.0.5", ">=9.2.0 <9.14.3 || >=10.0.0 <10.0.6", true},
	}
	for _, test := range tests {
		if got := versionSatisfiesRange(test.version, test.range_); got != test.want {
			t.Errorf("versionSatisfiesRange(%q, %q) = %v, want %v", test.version, test.range_, got, test.want)
		}
	}
}

func TestGitHubAdvisoryAffectsVersion(t *testing.T) {
	vulns := []ghVulnItem{{VulnerableVersionRange: ">=1.0.0 <1.6.1"}}
	if githubAdvisoryAffectsVersion(vulns, "4.1.4") {
		t.Fatal("vitest 4.1.4 must not match the 1.x vulnerable range")
	}
	if !githubAdvisoryAffectsVersion(vulns, "1.5.9") {
		t.Fatal("vitest 1.5.9 must match the vulnerable range")
	}
}

func TestVersionSatisfiesRangeNormalizesSemver(t *testing.T) {
	tests := []struct {
		version string
		range_  string
		want    bool
	}{
		{"v1.2.3+linux", "=1.2.3", true},
		{"1.2.3-beta.2", ">=1.2.3-beta.1 <1.2.3", true},
		{"1.2.3", ">=1.2.3-beta.1 <1.2.3", false},
		{"1.2.3", "<1.2.3", false},
		{"1.2.3", ">= 1.2.3", true},
	}
	for _, test := range tests {
		if got := versionSatisfiesRange(test.version, test.range_); got != test.want {
			t.Errorf("versionSatisfiesRange(%q, %q) = %v, want %v", test.version, test.range_, got, test.want)
		}
	}
}

func TestFilterVulnsForVersion(t *testing.T) {
	vulns := []Vuln{
		{ID: "OSV-fixed", VersionRanges: []string{"<1.2.3"}},
		{ID: "OSV-exact", AffectedVersions: []string{"1.2.3"}},
		{ID: "unscoped"},
	}
	got := FilterVulnsForVersion(vulns, "v1.2.3+build")
	if len(got) != 2 || got[0].ID != "OSV-exact" || got[1].ID != "unscoped" {
		t.Fatalf("unexpected filtered vulnerabilities: %+v", got)
	}
}

func TestFilterVulnsForVersion_KeepsAllWhenVersionUnparseable(t *testing.T) {
	vulns := []Vuln{
		{ID: "OSV-range", VersionRanges: []string{"<1.12"}},
		{ID: "OSV-exact", AffectedVersions: []string{"1.11.99.2"}},
	}
	for _, version := range []string{"1.11.99.2", "dev-master"} {
		got := FilterVulnsForVersion(vulns, version)
		if len(got) != len(vulns) {
			t.Errorf("version %q: kept %d of %d vulnerabilities, want all", version, len(got), len(vulns))
		}
	}
}

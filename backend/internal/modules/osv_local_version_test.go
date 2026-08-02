package modules

import "testing"

func rng(introduced, fixed string) osvVuln {
	return osvVuln{Affected: []osvAffected{{Ranges: []osvRange{{Events: []osvEvent{
		{Introduced: introduced}, {Fixed: fixed},
	}}}}}}
}

func TestOSVAffectsVersion_IntroducedPrereleaseBoundary(t *testing.T) {
	v := rng("1.26.0-0", "1.26.1")
	cases := []struct {
		version string
		want    bool
	}{
		{"1.26.0", true},
		{"1.26.0", true},
		{"1.26.1", false},
		{"1.26.2", false},
		{"1.25.9", false},
	}
	for _, c := range cases {
		if got := osvAffectsVersion(v, "", c.version); got != c.want {
			t.Errorf("osvAffectsVersion(%q) = %v, want %v", c.version, got, c.want)
		}
	}
}

func TestOSVAffectsVersion_PlainRanges(t *testing.T) {
	if !osvAffectsVersion(rng("0", "1.5.0"), "", "1.4.9") {
		t.Error("1.4.9 should be affected by [0, 1.5.0)")
	}
	if osvAffectsVersion(rng("0", "1.5.0"), "", "1.5.0") {
		t.Error("1.5.0 is fixed")
	}
	if !osvAffectsVersion(rng("2.0.0", ""), "", "2.3.1") {
		t.Error("2.3.1 should be affected by [2.0.0, ∞)")
	}
	if osvAffectsVersion(rng("2.0.0", ""), "", "1.9.9") {
		t.Error("1.9.9 predates introduced 2.0.0")
	}
}

func TestOSVAffectsVersion_MultipleRangesAndNormalizedVersions(t *testing.T) {
	v := osvVuln{Affected: []osvAffected{{Ranges: []osvRange{{Events: []osvEvent{
		{Introduced: "0"}, {Fixed: "1.5.0"},
		{Introduced: "2.0.0-0"}, {Fixed: "2.1.0"},
	}}}}}}
	cases := []struct {
		version string
		want    bool
	}{
		{"1.4.9", true},
		{"v1.5.0", false},
		{"1.6.0", false},
		{"2.0.0-beta.1", true},
		{"2.1.0", false},
	}
	for _, c := range cases {
		if got := osvAffectsVersion(v, "", c.version); got != c.want {
			t.Errorf("osvAffectsVersion(%q) = %v, want %v", c.version, got, c.want)
		}
	}
}

func TestOSVAffectsVersion_LastAffectedIsInclusive(t *testing.T) {
	v := osvVuln{Affected: []osvAffected{{Ranges: []osvRange{{Events: []osvEvent{
		{Introduced: "0"}, {LastAffected: "0.2.0"},
	}}}}}}
	if !osvAffectsVersion(v, "", "0.2.0") {
		t.Fatal("last_affected must remain vulnerable")
	}
	if osvAffectsVersion(v, "", "0.3.0") {
		t.Fatal("version after last_affected must be fixed")
	}
}

// Modelled on GHSA-38cx-cq6f-5755, which patches symfony/http-client in the
// 5.4 line but symfony/http-foundation only from 6.4 up. Scoring the whole
// record against http-foundation 5.4.3 used to report it as vulnerable.
func multiPackageAdvisory() osvVuln {
	entry := func(name, introduced, fixed string) osvAffected {
		return osvAffected{
			Package: osvPackage{Name: name, Ecosystem: "Packagist"},
			Ranges:  []osvRange{{Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}},
		}
	}
	return osvVuln{
		ID: "GHSA-multi-pkg",
		Affected: []osvAffected{
			entry("symfony/http-client", "5.4.0", "5.4.53"),
			entry("symfony/http-foundation", "6.4.0", "6.4.41"),
		},
	}
}

func TestOSVAffectsVersion_DoesNotLeakAcrossPackages(t *testing.T) {
	v := multiPackageAdvisory()
	if osvAffectsVersion(v, "symfony/http-foundation", "5.4.3") {
		t.Error("http-foundation 5.4.3 is outside its own range; a sibling package's range must not match")
	}
	if !osvAffectsVersion(v, "symfony/http-client", "5.4.3") {
		t.Error("http-client 5.4.3 is inside its own range")
	}
	if !osvAffectsVersion(v, "symfony/http-foundation", "6.4.0") {
		t.Error("http-foundation 6.4.0 is inside its own range")
	}
	if !osvAffectsVersion(v, "", "5.4.3") {
		t.Error("an unscoped lookup must keep the union behaviour")
	}
}

func TestToVulnForPackage_ScopesFixAndRanges(t *testing.T) {
	got := toVulnForPackage(multiPackageAdvisory(), "symfony/http-foundation")
	if got.FixedVersion != "6.4.41" {
		t.Errorf("FixedVersion = %q, want 6.4.41 (the sibling's 5.4.53 must not leak)", got.FixedVersion)
	}
	if len(got.VersionRanges) != 1 || got.VersionRanges[0] != ">=6.4.0 <6.4.41" {
		t.Errorf("VersionRanges = %v, want only the http-foundation range", got.VersionRanges)
	}
}

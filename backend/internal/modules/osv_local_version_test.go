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
		if got := osvAffectsVersion(v, c.version); got != c.want {
			t.Errorf("osvAffectsVersion(%q) = %v, want %v", c.version, got, c.want)
		}
	}
}

func TestOSVAffectsVersion_PlainRanges(t *testing.T) {
	if !osvAffectsVersion(rng("0", "1.5.0"), "1.4.9") {
		t.Error("1.4.9 should be affected by [0, 1.5.0)")
	}
	if osvAffectsVersion(rng("0", "1.5.0"), "1.5.0") {
		t.Error("1.5.0 is fixed")
	}
	if !osvAffectsVersion(rng("2.0.0", ""), "2.3.1") {
		t.Error("2.3.1 should be affected by [2.0.0, ∞)")
	}
	if osvAffectsVersion(rng("2.0.0", ""), "1.9.9") {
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
		if got := osvAffectsVersion(v, c.version); got != c.want {
			t.Errorf("osvAffectsVersion(%q) = %v, want %v", c.version, got, c.want)
		}
	}
}

func TestOSVAffectsVersion_LastAffectedIsInclusive(t *testing.T) {
	v := osvVuln{Affected: []osvAffected{{Ranges: []osvRange{{Events: []osvEvent{
		{Introduced: "0"}, {LastAffected: "0.2.0"},
	}}}}}}
	if !osvAffectsVersion(v, "0.2.0") {
		t.Fatal("last_affected must remain vulnerable")
	}
	if osvAffectsVersion(v, "0.3.0") {
		t.Fatal("version after last_affected must be fixed")
	}
}

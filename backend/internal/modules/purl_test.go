package modules

import "testing"

func TestBuildPURL_Composer(t *testing.T) {
	got := BuildPURL(Dependency{System: "PACKAGIST", Name: "zircote/swagger-php", Version: "4.8.3"})
	want := "pkg:composer/zircote/swagger-php@4.8.3"
	if got != want {
		t.Fatalf("unexpected purl: got=%q want=%q", got, want)
	}
}

func TestBuildPURL_Gem(t *testing.T) {
	got := BuildPURL(Dependency{System: "RUBYGEMS", Name: "activerecord", Version: "5.2.0"})
	want := "pkg:gem/activerecord@5.2.0"
	if got != want {
		t.Fatalf("unexpected purl: got=%q want=%q", got, want)
	}
}

func TestSupportedSystems_HasPackagist(t *testing.T) {
	if SupportedSystems["PACKAGIST"] != "Packagist" {
		t.Fatalf("PACKAGIST ecosystem mapping is missing")
	}
}

// Every system parsePurl can emit must resolve to an OSV ecosystem, otherwise
// QueryBatch asks OSV with an empty ecosystem and the component silently
// reports zero vulnerabilities.
func TestSupportedSystems_CoversParsedSystems(t *testing.T) {
	want := map[string]string{
		"NPM":       "npm",
		"MAVEN":     "Maven",
		"PYPI":      "PyPI",
		"RUBYGEMS":  "RubyGems",
		"GO":        "Go",
		"CARGO":     "crates.io",
		"NUGET":     "NuGet",
		"PACKAGIST": "Packagist",
		"SWIFT":     "SwiftURL",
	}
	for system, eco := range want {
		if SupportedSystems[system] != eco {
			t.Errorf("SupportedSystems[%q] = %q, want %q", system, SupportedSystems[system], eco)
		}
	}
}

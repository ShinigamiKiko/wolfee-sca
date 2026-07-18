package modules

import "testing"

func TestBuildPURL_Composer(t *testing.T) {
	got := BuildPURL(Dependency{System: "PACKAGIST", Name: "zircote/swagger-php", Version: "4.8.3"})
	want := "pkg:composer/zircote/swagger-php@4.8.3"
	if got != want {
		t.Fatalf("unexpected purl: got=%q want=%q", got, want)
	}
}

func TestSupportedSystems_HasPackagist(t *testing.T) {
	if SupportedSystems["PACKAGIST"] != "Packagist" {
		t.Fatalf("PACKAGIST ecosystem mapping is missing")
	}
}

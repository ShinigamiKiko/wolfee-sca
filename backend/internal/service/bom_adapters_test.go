package service

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"sca-go/internal/repository"
)

func samplePath(envKey, legacyPath string) string {
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return legacyPath
}

func TestTrivyReportDetection(t *testing.T) {
	t.Parallel()
	if looksLikeTrivyReport([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)) {
		t.Fatalf("CycloneDX BOM should NOT look like a Trivy report")
	}
	if !looksLikeTrivyReport([]byte(`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[]}`)) {
		t.Fatalf("Trivy report missed")
	}
	if looksLikeTrivyReport([]byte(`{"SchemaVersion":2}`)) {
		t.Fatalf("ambiguous JSON should not be classified as Trivy")
	}
	if looksLikeTrivyReport([]byte(`{"SchemaVersion":2,"Results":[]}`)) {
		t.Fatalf("SchemaVersion+Results without ArtifactType/Trivy should not be classified as Trivy")
	}
}

func TestTrivyReportToCycloneDX_Sample(t *testing.T) {
	t.Parallel()
	path := samplePath("WOLFEE_TEST_TRIVY_SAMPLE", "testdata/trivy-sample.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("sample missing (set WOLFEE_TEST_TRIVY_SAMPLE to provide it): %v", err)
	}
	if !looksLikeTrivyReport(raw) {
		t.Fatalf("sample not detected as Trivy report")
	}
	converted, err := parseTrivyReport(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var doc struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name            string `json:"name"`
			Version         string `json:"version"`
			Purl            string `json:"purl"`
			Scope           string `json:"scope"`
			Vulnerabilities []struct {
				ID       string   `json:"id"`
				Severity string   `json:"severity"`
				CVSSV3   float64  `json:"cvssV3"`
				Aliases  []string `json:"aliases"`
				Fixed    []string `json:"fixed"`
			} `json:"vulnerabilities"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(converted, &doc); err != nil {
		t.Fatalf("decode converted: %v", err)
	}
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Fatalf("bad format: %s %s", doc.BomFormat, doc.SpecVersion)
	}
	if len(doc.Components) == 0 {
		t.Fatalf("no components in conversion")
	}
	var stdlib *struct {
		Name            string `json:"name"`
		Version         string `json:"version"`
		Purl            string `json:"purl"`
		Scope           string `json:"scope"`
		Vulnerabilities []struct {
			ID       string   `json:"id"`
			Severity string   `json:"severity"`
			CVSSV3   float64  `json:"cvssV3"`
			Aliases  []string `json:"aliases"`
			Fixed    []string `json:"fixed"`
		} `json:"vulnerabilities"`
	}
	for i := range doc.Components {
		if doc.Components[i].Name == "stdlib" {
			stdlib = &doc.Components[i]
			break
		}
	}
	if stdlib == nil {
		t.Fatalf("stdlib component missing")
	}
	if stdlib.Scope != "required" {
		t.Fatalf("stdlib scope = %q, want required", stdlib.Scope)
	}
	if !strings.Contains(stdlib.Purl, "@") {
		t.Fatalf("stdlib purl missing version: %s", stdlib.Purl)
	}
	if len(stdlib.Vulnerabilities) == 0 {
		t.Fatalf("stdlib has no embedded vulnerabilities — Trivy CVEs were lost")
	}
	var found bool
	for _, v := range stdlib.Vulnerabilities {
		if v.ID == "CVE-2024-24790" {
			found = true
			if v.Severity != "CRITICAL" {
				t.Errorf("CVE severity = %s, want CRITICAL", v.Severity)
			}
			if v.CVSSV3 < 9.0 {
				t.Errorf("CVE CVSSv3 = %v, want >=9", v.CVSSV3)
			}
			if len(v.Fixed) < 2 {
				t.Errorf("CVE fixed versions = %v, want both 1.21.11 and 1.22.4", v.Fixed)
			}
			if len(v.Aliases) == 0 || v.Aliases[0] != "GO-2024-2887" {
				t.Errorf("CVE aliases = %v, want GO-2024-2887", v.Aliases)
			}
		}
	}
	if !found {
		t.Fatalf("CVE-2024-24790 missing from stdlib vulns")
	}

	normalized, count, err := validateCycloneDX(raw)
	if err != nil {
		t.Fatalf("validateCycloneDX rejected Trivy input: %v", err)
	}
	if count == 0 {
		t.Fatalf("validateCycloneDX got zero components after conversion")
	}
	if !strings.Contains(string(normalized), `"bomFormat":"CycloneDX"`) {
		t.Fatalf("normalized bytes are not CycloneDX")
	}
}

func TestTrivyReportEndToEndIngest(t *testing.T) {
	t.Parallel()
	path := samplePath("WOLFEE_TEST_TRIVY_SAMPLE", "testdata/trivy-sample.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("sample missing (set WOLFEE_TEST_TRIVY_SAMPLE to provide it): %v", err)
	}
	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "trivy-proj")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		return ScanResult{}, nil
	}}, passRules{})
	if _, err := svc.UploadBOM(context.Background(), "trivy-proj", raw); err != nil {
		t.Fatalf("UploadBOM: %v", err)
	}
	processed, err := svc.ProcessNextJob(context.Background())
	if err != nil || !processed {
		t.Fatalf("ProcessNextJob: processed=%v err=%v", processed, err)
	}
	comps, err := svc.GetComponents(context.Background(), "trivy-proj")
	if err != nil {
		t.Fatalf("GetComponents: %v", err)
	}
	var foundStd bool
	for _, c := range comps {
		if c.Name == "stdlib" {
			foundStd = true
			if c.Relation != "direct" {
				t.Errorf("stdlib relation = %s, want direct", c.Relation)
			}
			if !strings.HasPrefix(c.Purl, "pkg:golang/stdlib@") {
				t.Errorf("stdlib purl = %s", c.Purl)
			}
		}
	}
	if !foundStd {
		t.Fatalf("stdlib missing after end-to-end Trivy ingest")
	}
}

func TestGrypeReportDetection(t *testing.T) {
	t.Parallel()
	if looksLikeGrypeReport([]byte(`{"matches":[]}`)) {
		t.Fatalf("matches without descriptor should not be classified as grype")
	}
	if !looksLikeGrypeReport([]byte(`{"matches":[],"descriptor":{"name":"grype","version":"0.1"}}`)) {
		t.Fatalf("grype report missed")
	}
	if looksLikeGrypeReport([]byte(`{"matches":[],"descriptor":{"name":"trivy"}}`)) {
		t.Fatalf("trivy report should not be classified as grype")
	}
}

func TestGrypeReportEndToEndIngest(t *testing.T) {
	t.Parallel()
	path := samplePath("WOLFEE_TEST_GRYPE_SAMPLE", "testdata/grype-sample.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("sample missing (set WOLFEE_TEST_GRYPE_SAMPLE to provide it): %v", err)
	}
	if !looksLikeGrypeReport(raw) {
		t.Fatalf("grype sample not detected")
	}
	parsed, err := parseGrypeReport(raw)
	if err != nil {
		t.Fatalf("parseGrypeReport: %v", err)
	}
	var doc struct {
		Components []struct {
			Name            string `json:"name"`
			Version         string `json:"version"`
			Purl            string `json:"purl"`
			Scope           string `json:"scope"`
			Vulnerabilities []struct {
				ID       string   `json:"id"`
				Aliases  []string `json:"aliases"`
				Severity string   `json:"severity"`
				CVSSV3   float64  `json:"cvssV3"`
				EPSS     float64  `json:"epss"`
			} `json:"vulnerabilities"`
		} `json:"components"`
	}
	if err := json.Unmarshal(parsed, &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(doc.Components) < 2 {
		t.Fatalf("want at least 2 components from grype sample, got %d", len(doc.Components))
	}
	var foundCrypto bool
	for _, c := range doc.Components {
		if c.Name == "golang.org/x/crypto" {
			foundCrypto = true
			if c.Scope != "required" {
				t.Errorf("crypto scope = %s", c.Scope)
			}
			if len(c.Vulnerabilities) == 0 {
				t.Errorf("crypto has no vulns")
			}
			var hasCryptoCVE bool
			for _, v := range c.Vulnerabilities {
				if v.ID == "GHSA-hcg3-q754-cr77" {
					hasCryptoCVE = true
					hasCveAlias := false
					for _, a := range v.Aliases {
						if a == "CVE-2025-22869" {
							hasCveAlias = true
						}
					}
					if !hasCveAlias {
						t.Errorf("CVE alias missing on GHSA")
					}
					if v.Severity != "HIGH" {
						t.Errorf("severity = %s, want HIGH", v.Severity)
					}
					if v.CVSSV3 < 7.0 {
						t.Errorf("cvssV3 = %v, want >=7", v.CVSSV3)
					}
					if v.EPSS <= 0 {
						t.Errorf("EPSS missing")
					}
				}
			}
			if !hasCryptoCVE {
				t.Errorf("GHSA-hcg3-q754-cr77 not on crypto")
			}
		}
	}
	if !foundCrypto {
		t.Fatalf("golang.org/x/crypto component missing")
	}

	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "grype-proj")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		return ScanResult{}, nil
	}}, passRules{})
	if _, err := svc.UploadBOM(context.Background(), "grype-proj", raw); err != nil {
		t.Fatalf("UploadBOM: %v", err)
	}
	processed, err := svc.ProcessNextJob(context.Background())
	if err != nil || !processed {
		t.Fatalf("ProcessNextJob: processed=%v err=%v", processed, err)
	}
	comps, err := svc.GetComponents(context.Background(), "grype-proj")
	if err != nil {
		t.Fatalf("GetComponents: %v", err)
	}
	var foundCryptoDB bool
	for _, c := range comps {
		if c.Name == "golang.org/x/crypto" {
			foundCryptoDB = true
		}
	}
	if !foundCryptoDB {
		t.Fatalf("crypto missing after end-to-end Grype ingest")
	}
}

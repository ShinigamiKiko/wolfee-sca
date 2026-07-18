package service

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateCycloneDX_AcceptsSyftXML(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" serialNumber="urn:uuid:test" version="1">
  <metadata>
    <timestamp>2026-04-21T17:00:00Z</timestamp>
    <component bom-ref="root-ref" type="application">
      <name>acme-app</name>
      <version>1.0.0</version>
      <purl>pkg:npm/acme-app@1.0.0</purl>
    </component>
  </metadata>
  <components>
    <component bom-ref="pkg:composer/vendor/pkg@1.2.3" type="library">
      <name>vendor/pkg</name>
      <version>1.2.3</version>
      <purl>pkg:composer/vendor/pkg@1.2.3</purl>
    </component>
  </components>
</bom>`)

	normalized, count, err := validateCycloneDX(raw)
	if err != nil {
		t.Fatalf("validateCycloneDX returned error: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 component, got %d", count)
	}

	var doc struct {
		BomFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Version      int    `json:"version"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
			Component struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Version string `json:"version"`
				Purl    string `json:"purl"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Purl    string `json:"purl"`
			Group   string `json:"group"`
		} `json:"components"`
	}
	if err := json.Unmarshal(normalized, &doc); err != nil {
		t.Fatalf("normalized output is not valid JSON: %v", err)
	}
	if doc.BomFormat != "CycloneDX" {
		t.Fatalf("expected bomFormat CycloneDX, got %q", doc.BomFormat)
	}
	if doc.SpecVersion != "1.6" {
		t.Fatalf("expected specVersion 1.6, got %q", doc.SpecVersion)
	}
	if doc.SerialNumber != "urn:uuid:test" {
		t.Fatalf("expected serialNumber to be preserved, got %q", doc.SerialNumber)
	}
	if doc.Version != 1 {
		t.Fatalf("expected version 1, got %d", doc.Version)
	}
	if doc.Metadata.Timestamp != "2026-04-21T17:00:00Z" {
		t.Fatalf("expected metadata.timestamp preserved, got %q", doc.Metadata.Timestamp)
	}
	if doc.Metadata.Component.Type != "application" {
		t.Fatalf("expected metadata.component.type application, got %q", doc.Metadata.Component.Type)
	}
	if doc.Metadata.Component.Name != "acme-app" {
		t.Fatalf("expected metadata.component.name preserved, got %q", doc.Metadata.Component.Name)
	}
	if len(doc.Components) != 1 {
		t.Fatalf("expected 1 component in normalized JSON, got %d", len(doc.Components))
	}
	c := doc.Components[0]
	if c.Type != "library" {
		t.Fatalf("expected component type library, got %q", c.Type)
	}
	if c.Name != "vendor/pkg" {
		t.Fatalf("expected component name preserved, got %q", c.Name)
	}
	if c.Version != "1.2.3" {
		t.Fatalf("expected component version preserved, got %q", c.Version)
	}
	if c.Purl != "pkg:composer/vendor/pkg@1.2.3" {
		t.Fatalf("expected component purl preserved, got %q", c.Purl)
	}
}

func TestValidateCycloneDX_XMLFallbackFromPurl(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" serialNumber="urn:uuid:test2" version="1">
  <components>
    <component bom-ref="pkg:npm/axios@1.6.0" type="library">
      <purl>pkg:npm/axios@1.6.0</purl>
    </component>
  </components>
</bom>`)

	normalized, _, err := validateCycloneDX(raw)
	if err != nil {
		t.Fatalf("validateCycloneDX returned error: %v", err)
	}
	var doc struct {
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Purl    string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(normalized, &doc); err != nil {
		t.Fatalf("normalized output is not valid JSON: %v", err)
	}
	if len(doc.Components) != 1 {
		t.Fatalf("expected 1 component, got %d", len(doc.Components))
	}
	if doc.Components[0].Name != "axios" {
		t.Fatalf("expected name derived from purl to be axios, got %q", doc.Components[0].Name)
	}
	if doc.Components[0].Version != "1.6.0" {
		t.Fatalf("expected version derived from purl to be 1.6.0, got %q", doc.Components[0].Version)
	}
}

func TestValidateCycloneDX_ComponentTypeDefaultsToLibrary(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" serialNumber="urn:uuid:test3" version="1">
  <components>
    <component bom-ref="pkg:npm/express@4.18.2">
      <name>express</name>
      <version>4.18.2</version>
      <purl>pkg:npm/express@4.18.2</purl>
    </component>
  </components>
</bom>`)

	normalized, _, err := validateCycloneDX(raw)
	if err != nil {
		t.Fatalf("validateCycloneDX returned error: %v", err)
	}
	if !strings.Contains(string(normalized), `"type":"library"`) {
		t.Fatalf("expected default component type to be library in: %s", string(normalized))
	}
}

func TestValidateCycloneDX_SBOMVariants(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantErr   bool
		wantCount int
	}{
		{
			name:      "syft/cdxgen plain CycloneDX (root bomFormat)",
			raw:       `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`,
			wantCount: 1,
		},
		{
			name:      "empty SBOM, no components, no vulns",
			raw:       `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`,
			wantCount: 0,
		},
		{
			name:      "cdxgen default spec 1.7",
			raw:       `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`,
			wantCount: 1,
		},
		{
			name:      "wolfee-cli native report (bomFormat under document)",
			raw:       `{"source":"src:/app","generatedAt":"2026-05-16T20:00:11Z","document":{"bomFormat":"CycloneDX","specVersion":"1.6"},"components":[{"name":"react","version":"18.3.1","purl":"pkg:npm/react@18.3.1","reachable":"in-use","importSite":"src/App.jsx:1","importLine":"import React from 'react'"}]}`,
			wantCount: 1,
		},
		{
			name:    "neither root nor document bomFormat → rejected",
			raw:     `{"specVersion":"1.6","components":[]}`,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, count, err := validateCycloneDX([]byte(tc.raw))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("validateCycloneDX returned error: %v", err)
			}
			if count != tc.wantCount {
				t.Fatalf("expected %d components, got %d", tc.wantCount, count)
			}
		})
	}
}

func TestBuildRelationMap_WolfeeAndStandard(t *testing.T) {
	standard := `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"bom-ref":"root"}},
		"components":[{"name":"a","purl":"pkg:npm/a@1","bom-ref":"a"},{"name":"b","purl":"pkg:npm/b@1","bom-ref":"b"}],
		"dependencies":[{"ref":"root","dependsOn":["a"]},{"ref":"a","dependsOn":["b"]}]}`
	doc, err := parseJobBOMDocument([]byte(standard))
	if err != nil {
		t.Fatalf("parse standard: %v", err)
	}
	rel := buildRelationMap(doc)
	if rel["a"] != "direct" || rel["b"] != "transitive" {
		t.Fatalf("standard metadata: expected a=direct b=transitive, got %v", rel)
	}

	wolfee := `{"source":"src:/app","document":{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"root"}}},
		"components":[{"name":"a","purl":"pkg:npm/a@1","bom-ref":"a","reachable":"in-use","packageUsage":"used","occurrences":["src/App.jsx","src/main.jsx"],"introducedBy":"src/store/projects.js","vulnerabilities":[{"id":"GHSA-xxxx","cve":"CVE-2026-1","reachable":"reachable","callSite":"pkg/foo.go:42","callLine":"foo.Bar(input)"}]},{"name":"b","purl":"pkg:npm/b@1","bom-ref":"b","packageUsage":"used-transitive"}],
		"dependencies":[{"ref":"root","dependsOn":["a"]},{"ref":"a","dependsOn":["b"]}]}`
	doc2, err := parseJobBOMDocument([]byte(wolfee))
	if err != nil {
		t.Fatalf("parse wolfee: %v", err)
	}
	if doc2.Components[0].Reachable != "in-use" {
		t.Fatalf("expected reachable parsed, got %q", doc2.Components[0].Reachable)
	}
	if doc2.Components[0].PkgUsage != "used" || doc2.Components[1].PkgUsage != "used-transitive" {
		t.Fatalf("expected packageUsage parsed, got %q / %q", doc2.Components[0].PkgUsage, doc2.Components[1].PkgUsage)
	}
	cv := doc2.Components[0].Vulnerabilities
	if len(cv) != 1 || cv[0].CVE != "CVE-2026-1" || cv[0].Reachable != "reachable" || cv[0].CallSite != "pkg/foo.go:42" || cv[0].CallLine != "foo.Bar(input)" {
		t.Fatalf("expected per-CVE reachability parsed, got %+v", cv)
	}
	if len(doc2.Components[0].Occurrences) != 2 || doc2.Components[0].Occurrences[0] != "src/App.jsx" || doc2.Components[0].IntroducedBy != "src/store/projects.js" {
		t.Fatalf("expected occurrences/introducedBy parsed, got %+v / %q", doc2.Components[0].Occurrences, doc2.Components[0].IntroducedBy)
	}
	rel2 := buildRelationMap(doc2)
	if rel2["a"] != "direct" || rel2["b"] != "transitive" {
		t.Fatalf("wolfee document.metadata: expected a=direct b=transitive, got %v", rel2)
	}
}

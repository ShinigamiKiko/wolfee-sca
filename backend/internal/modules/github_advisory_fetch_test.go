package modules

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchGitHubAdvisory_GHSA29mw(t *testing.T) {
	t.Setenv("WOLFEE_DEPS_EXTERNAL", "true")
	t.Setenv("WOLFEE_ONLINE_OSV_DEPS", "")

	origClient := httpClient
	defer func() { httpClient = origClient }()

	fixture := `{
	  "ghsa_id": "GHSA-29mw-wpgm-hmr9",
	  "cve_id": "CVE-2020-28500",
	  "severity": "critical",
	  "summary": "Prototype pollution in lodash",
	  "description": "Affected function: zipObjectDeep().",
	  "published_at": "2021-02-15T12:00:00Z",
	  "identifiers": [
	    {"type":"GHSA","value":"GHSA-29mw-wpgm-hmr9"},
	    {"type":"CVE","value":"CVE-2020-28500"}
	  ],
	  "references": [
	    {"url":"https://github.com/lodash/lodash/issues/4759"},
	    {"url":"https://nvd.nist.gov/vuln/detail/CVE-2020-28500"}
	  ],
	  "cvss": {"score": 9.3, "vector_string":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
	  "epss": {"percentage":0.9432, "percentile":0.997},
	  "vulnerabilities": [
	    {
	      "package": {"name": "lodash"},
	      "vulnerable_functions": ["zipObjectDeep"],
	      "first_patched_version": {"identifier":"4.17.21"}
	    }
	  ]
	}`

	httpClient = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.URL.String(), "/GHSA-29mw-wpgm-hmr9") {
			t.Fatalf("unexpected URL: %s", r.URL.String())
		}
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(fixture)),
			Header:     make(http.Header),
		}, nil
	})}

	adv := fetchGitHubAdvisory(context.Background(), "GHSA-29mw-wpgm-hmr9")
	if adv == nil {
		t.Fatal("expected advisory")
	}

	if adv.Vuln.CVE != "CVE-2020-28500" || adv.Vuln.Severity != "CRITICAL" {
		t.Fatalf("unexpected cve/severity: %+v", adv.Vuln)
	}
	if adv.Vuln.Fix != "4.17.21" {
		t.Fatalf("expected fix 4.17.21, got %q", adv.Vuln.Fix)
	}
	if len(adv.Vuln.Functions) != 1 || adv.Vuln.Functions[0] != "zipObjectDeep" {
		t.Fatalf("expected function zipObjectDeep, got %+v", adv.Vuln.Functions)
	}
	if adv.EPSS == nil || adv.CVSS == nil || adv.CVSS.CVSS3 == nil {
		t.Fatalf("expected EPSS and CVSS, got EPSS=%+v CVSS=%+v", adv.EPSS, adv.CVSS)
	}
	if adv.CVSS.CVSS3.Score != 9.3 {
		t.Fatalf("expected cvss 9.3, got %.2f", adv.CVSS.CVSS3.Score)
	}
}

func TestFetchGitHubAdvisory_MalwareType(t *testing.T) {
	t.Setenv("WOLFEE_DEPS_EXTERNAL", "true")
	t.Setenv("WOLFEE_ONLINE_OSV_DEPS", "")

	origClient := httpClient
	defer func() { httpClient = origClient }()

	fixture := `{
	  "ghsa_id": "GHSA-malw-ware-test",
	  "severity": "critical",
	  "advisory_type": "malware",
	  "summary": "Malicious package steals tokens",
	  "description": "The package contains intentionally malicious code.",
	  "published_at": "2025-01-15T12:00:00Z",
	  "identifiers": [{"type":"GHSA","value":"GHSA-malw-ware-test"}],
	  "references": [{"url":"https://github.com/advisories/GHSA-malw-ware-test"}]
	}`

	httpClient = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(fixture)),
			Header:     make(http.Header),
		}, nil
	})}

	adv := fetchGitHubAdvisory(context.Background(), "GHSA-malw-ware-test")
	if adv == nil {
		t.Fatal("expected advisory")
	}
	if !adv.IsMalware() {
		t.Fatal("expected advisory_type=malware to be detected")
	}
}

package service

import (
	"context"
	"testing"

	"sca-go/internal/repository"
)

func TestCLIEnrichedReportPreservesFindingsAndSignals(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	seedProject(t, stores, "cli-report")
	svc := New(stores, fakeScanner{scan: func(_, _, _ string) (ScanResult, error) {
		t.Fatal("enriched report must not invoke the server scanner")
		return ScanResult{}, nil
	}}, passRules{})

	raw := []byte(`{"generator":"wolfee-cli","source":"fs:app","document":{"bomFormat":"CycloneDX","specVersion":"1.6"},"components":[{"bom-ref":"pkg","name":"evil-pkg","version":"1.0.0","purl":"pkg:npm/evil-pkg@1.0.0","scope":"required","packageUsage":"used","toxic":{"found":true,"categories":["ddos"],"notes":["wipes filesystem"],"commitLink":"https://github.com/example/evil-pkg"},"malware":{"found":true,"id":"MAL-1","summary":"malicious package","reference":"https://osv.dev/vulnerability/MAL-1","sources":[{"name":"ossf","id":"MAL-1","url":"https://example.test/mal-1"}],"discrepancy":"feed mismatch"},"vulnerabilities":[{"id":"GHSA-test","cve":"CVE-2099-0001","aliases":["CVE-2099-0001"],"title":"test vuln","description":"details","severity":"HIGH","cvss":8.1,"cvssVector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","fixed":["2.0.0"],"reference":"https://example.test/CVE-2099-0001","inKev":true,"epss":0.7,"epssPercentile":0.9,"pocs":["https://example.test/poc"],"reachable":"reachable","callSite":"src/main.go:10","callLine":"10"}]}]}`)

	if _, err := svc.UploadBOM(context.Background(), "cli-report", raw); err != nil {
		t.Fatalf("UploadBOM: %v", err)
	}
	processed, err := svc.ProcessNextJob(context.Background())
	if err != nil || !processed {
		t.Fatalf("ProcessNextJob: processed=%v err=%v", processed, err)
	}

	components, err := svc.GetComponents(context.Background(), "cli-report")
	if err != nil || len(components) != 1 {
		t.Fatalf("components: len=%d err=%v", len(components), err)
	}
	c := components[0]
	if !c.IsToxic || c.ToxicType != "ddos" || c.ToxicDesc != "wipes filesystem" || c.ToxicCommit == "" {
		t.Errorf("toxic signal lost: %+v", c)
	}
	if !c.IsMalware || c.MalwareID != "MAL-1" || len(c.MalwareSources) != 1 || c.MalwareMismatch != "feed mismatch" {
		t.Errorf("malware signal lost: %+v", c)
	}

	findings, err := svc.GetFindings(context.Background(), "cli-report")
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings: len=%d err=%v", len(findings), err)
	}
	f := findings[0]
	if f.Vulnerability.ID != "GHSA-test" || f.Vulnerability.CVE != "CVE-2099-0001" || f.Vulnerability.FixedVersion != "2.0.0" {
		t.Errorf("finding identity/remediation lost: %+v", f.Vulnerability)
	}
	if f.Vulnerability.InKEV != true || f.Vulnerability.EPSS != 0.7 || !f.Vulnerability.HasPoC || f.VulnReachable != "reachable" {
		t.Errorf("finding enrichment lost: %+v", f)
	}
}

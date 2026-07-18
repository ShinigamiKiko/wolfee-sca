package localdata

import "testing"

func TestDecodeNVDPayload_CVEAPIv2Wrapper(t *testing.T) {
	raw := []byte(`{
	  "vulnerabilities": [
	    {
	      "cve": {
	        "id": "CVE-2024-1111",
	        "descriptions": [{"lang":"en","value":"sample"}],
	        "metrics": {
	          "cvssMetricV31": [{"cvssData":{"vectorString":"CVSS:3.1/AV:N","baseScore":9.8,"baseSeverity":"CRITICAL"}}]
	        }
	      }
	    }
	  ]
	}`)
	out := decodeNVDPayload(raw)
	if len(out) != 1 {
		t.Fatalf("want 1 record, got %d", len(out))
	}
	got := out[0]
	if got.CVE != "CVE-2024-1111" {
		t.Errorf("CVE = %q", got.CVE)
	}
	if got.CVSS3Score != 9.8 || got.CVSS3Sev != "CRITICAL" {
		t.Errorf("CVSS3 = %v / %q", got.CVSS3Score, got.CVSS3Sev)
	}
	if got.Description != "sample" {
		t.Errorf("Description = %q", got.Description)
	}
}

func TestDecodeNVDPayload_TopLevelArray(t *testing.T) {
	raw := []byte(`[
	  {"id":"CVE-2023-2222","descriptions":[{"lang":"en","value":"x"}],
	   "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH","vectorString":"v"}}]}},
	  {"id":"CVE-2023-3333","descriptions":[{"lang":"en","value":"y"}],
	   "metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":5.0,"vectorString":"v2"},"baseSeverity":"MEDIUM"}]}}
	]`)
	out := decodeNVDPayload(raw)
	if len(out) != 2 {
		t.Fatalf("want 2 records, got %d", len(out))
	}
	byID := map[string]*NVDCVSSEntry{}
	for _, e := range out {
		byID[e.CVE] = e
	}
	if e := byID["CVE-2023-2222"]; e == nil || e.CVSS3Score != 7.5 {
		t.Errorf("CVE-2023-2222 not parsed: %+v", e)
	}
	if e := byID["CVE-2023-3333"]; e == nil || e.CVSS2Score != 5.0 || e.CVSS2Sev != "MEDIUM" {
		t.Errorf("CVE-2023-3333 not parsed: %+v", e)
	}
}

func TestDecodeNVDPayload_LegacyCVEItems(t *testing.T) {
	raw := []byte(`{"CVE_Items":[
	  {"cve":{"CVE_data_meta":{"ID":"CVE-2018-9999"},
	          "description":{"description_data":[{"lang":"en","value":"old"}]}},
	   "impact":{"baseMetricV3":{"cvssV3":{"vectorString":"CVSS:3.1/AV:L","baseScore":4.0,"baseSeverity":"MEDIUM"}}}}
	]}`)
	out := decodeNVDPayload(raw)
	if len(out) != 1 {
		t.Fatalf("want 1 record, got %d", len(out))
	}
	if out[0].CVE != "CVE-2018-9999" || out[0].CVSS3Score != 4.0 {
		t.Errorf("legacy not parsed: %+v", out[0])
	}
}

func TestDecodeNVDPayload_SecondaryOnlyCVSS(t *testing.T) {
	raw := []byte(`{"vulnerabilities":[{"cve":{
	  "id":"CVE-2026-32280",
	  "descriptions":[{"lang":"en","value":"path traversal"}],
	  "metrics":{
	    "cvssMetricV31":[{
	      "source":"134c704f-9b21-4f2e-91b3-4a467353bcc0",
	      "type":"Secondary",
	      "cvssData":{
	        "version":"3.1",
	        "vectorString":"CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
	        "baseScore":2.5,
	        "baseSeverity":"LOW"
	      },
	      "exploitabilityScore":1.0,
	      "impactScore":1.4
	    }]
	  },
	  "weaknesses":[],
	  "configurations":[]
	}}]}`)
	out := decodeNVDPayload(raw)
	if len(out) != 1 {
		t.Fatalf("want 1 record, got %d", len(out))
	}
	got := out[0]
	if got.CVE != "CVE-2026-32280" {
		t.Errorf("CVE = %q", got.CVE)
	}
	if got.CVSS3Score != 2.5 {
		t.Errorf("CVSS3Score = %v, want 2.5", got.CVSS3Score)
	}
	if got.CVSS3Sev != "LOW" {
		t.Errorf("CVSS3Sev = %q, want LOW", got.CVSS3Sev)
	}
}

func TestDecodeNVDPayload_CVSS40(t *testing.T) {
	raw := []byte(`{"vulnerabilities":[{"cve":{
	  "id":"CVE-2026-99999",
	  "descriptions":[{"lang":"en","value":"test v4.0"}],
	  "metrics":{
	    "cvssMetricV40":[{
	      "source":"nvd@nist.gov",
	      "type":"Primary",
	      "cvssData":{
	        "version":"4.0",
	        "vectorString":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	        "baseScore":9.3,
	        "baseSeverity":"CRITICAL"
	      }
	    }]
	  }
	}}]}`)
	out := decodeNVDPayload(raw)
	if len(out) != 1 {
		t.Fatalf("want 1 record, got %d", len(out))
	}
	got := out[0]
	if got.CVE != "CVE-2026-99999" {
		t.Errorf("CVE = %q", got.CVE)
	}
	if got.CVSS3Score != 9.3 {
		t.Errorf("CVSS3Score = %v, want 9.3", got.CVSS3Score)
	}
	if got.CVSS3Sev != "CRITICAL" {
		t.Errorf("CVSS3Sev = %q, want CRITICAL", got.CVSS3Sev)
	}
}

func TestDecodeNVDPayload_Garbage(t *testing.T) {
	if got := decodeNVDPayload([]byte(`{"unrelated":42}`)); len(got) != 0 {
		t.Errorf("want 0 from unknown shape, got %d", len(got))
	}
	if got := decodeNVDPayload([]byte(`not json`)); len(got) != 0 {
		t.Errorf("want 0 from non-json, got %d", len(got))
	}
	if got := decodeNVDPayload(nil); len(got) != 0 {
		t.Errorf("want 0 from nil, got %d", len(got))
	}
}

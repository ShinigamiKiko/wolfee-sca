package localdata

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type NVDCVSSEntry struct {
	CVE           string
	Description   string
	CVSS3Score    float64
	CVSS3Vector   string
	CVSS3Sev      string
	CVSS2Score    float64
	CVSS2Vector   string
	CVSS2Sev      string
	VersionRanges []string
}

var (
	nvdOnce  sync.Once
	nvdIndex map[string]*NVDCVSSEntry
)

func NVDIndex() map[string]*NVDCVSSEntry {
	nvdOnce.Do(func() {
		nvdIndex = make(map[string]*NVDCVSSEntry)

		nvdDir := filepath.Join(dataDir, "nvd")
		entries, err := os.ReadDir(nvdDir)
		if err != nil {
			fmt.Printf("[localdata] NVD dir not found: %v\n", err)
			return
		}

		filesParsed, recordsParsed := 0, 0
		for _, e := range entries {
			if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
				continue
			}
			added := parseNVDFile(filepath.Join(nvdDir, e.Name()))
			if added > 0 {
				filesParsed++
				recordsParsed += added
			}
		}
		fmt.Printf("[localdata] NVD loaded: %d CVEs from %d files\n", len(nvdIndex), filesParsed)
		_ = recordsParsed
	})
	return nvdIndex
}

func parseNVDFile(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	records := decodeNVDPayload(b)
	for _, r := range records {
		if r == nil || r.CVE == "" {
			continue
		}
		nvdIndex[r.CVE] = r
	}
	return len(records)
}

func decodeNVDPayload(raw []byte) []*NVDCVSSEntry {
	trimmed := bytes.TrimLeftFunc(raw, isJSONSpace)
	if len(trimmed) == 0 {
		return nil
	}

	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil
		}
		out := make([]*NVDCVSSEntry, 0, len(arr))
		for _, item := range arr {
			if e := decodeOneRecord(item); e != nil {
				out = append(out, e)
			}
		}
		return out
	}

	var wrap struct {
		Vulnerabilities []struct {
			CVE json.RawMessage `json:"cve"`
		} `json:"vulnerabilities"`
		CVEItemsLegacy []json.RawMessage `json:"CVE_Items"`
		CVEItemsLower  []json.RawMessage `json:"cve_items"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil
	}

	out := make([]*NVDCVSSEntry, 0,
		len(wrap.Vulnerabilities)+len(wrap.CVEItemsLegacy)+len(wrap.CVEItemsLower))
	for _, v := range wrap.Vulnerabilities {
		if e := decodeOneRecord(v.CVE); e != nil {
			out = append(out, e)
		}
	}
	for _, item := range wrap.CVEItemsLegacy {
		if e := decodeOneRecord(item); e != nil {
			out = append(out, e)
		}
	}
	for _, item := range wrap.CVEItemsLower {
		if e := decodeOneRecord(item); e != nil {
			out = append(out, e)
		}
	}
	return out
}

func isJSONSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

func decodeOneRecord(raw json.RawMessage) *NVDCVSSEntry {
	if len(raw) == 0 {
		return nil
	}

	var modern struct {
		ID           string `json:"id"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics struct {
			CVSSMetricV40 []cvssV3Metric `json:"cvssMetricV40"`
			CVSSMetricV31 []cvssV3Metric `json:"cvssMetricV31"`
			CVSSMetricV30 []cvssV3Metric `json:"cvssMetricV30"`
			CVSSMetricV2  []cvssV2Metric `json:"cvssMetricV2"`
		} `json:"metrics"`
		Configurations []struct {
			Nodes []struct {
				CPEMatch []struct {
					Vulnerable            bool   `json:"vulnerable"`
					VersionStartIncluding string `json:"versionStartIncluding"`
					VersionStartExcluding string `json:"versionStartExcluding"`
					VersionEndIncluding   string `json:"versionEndIncluding"`
					VersionEndExcluding   string `json:"versionEndExcluding"`
				} `json:"cpeMatch"`
			} `json:"nodes"`
		} `json:"configurations"`
	}
	if err := json.Unmarshal(raw, &modern); err == nil && modern.ID != "" {
		e := &NVDCVSSEntry{CVE: modern.ID}
		for _, d := range modern.Descriptions {
			if d.Lang == "en" {
				e.Description = d.Value
				break
			}
		}
		applyCVSSv3(e, modern.Metrics.CVSSMetricV31)
		if e.CVSS3Score == 0 {
			applyCVSSv3(e, modern.Metrics.CVSSMetricV30)
		}
		if e.CVSS3Score == 0 {
			applyCVSSv3(e, modern.Metrics.CVSSMetricV40)
		}
		applyCVSSv2(e, modern.Metrics.CVSSMetricV2)
		for _, configuration := range modern.Configurations {
			for _, node := range configuration.Nodes {
				for _, match := range node.CPEMatch {
					if !match.Vulnerable {
						continue
					}
					lower, upper := "", ""
					if match.VersionStartIncluding != "" {
						lower = ">=" + match.VersionStartIncluding
					} else if match.VersionStartExcluding != "" {
						lower = ">" + match.VersionStartExcluding
					}
					if match.VersionEndIncluding != "" {
						upper = "<=" + match.VersionEndIncluding
					} else if match.VersionEndExcluding != "" {
						upper = "<" + match.VersionEndExcluding
					}
					if lower != "" || upper != "" {
						e.VersionRanges = append(e.VersionRanges, lower+" "+upper)
					}
				}
			}
		}
		return e
	}

	var legacy struct {
		CVE struct {
			Meta struct {
				ID string `json:"ID"`
			} `json:"CVE_data_meta"`
			Description struct {
				DescriptionData []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"description_data"`
			} `json:"description"`
		} `json:"cve"`
		Impact struct {
			BaseMetricV3 *struct {
				CVSSV3 struct {
					VectorString string  `json:"vectorString"`
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvssV3"`
			} `json:"baseMetricV3"`
			BaseMetricV2 *struct {
				CVSSV2 struct {
					VectorString string  `json:"vectorString"`
					BaseScore    float64 `json:"baseScore"`
				} `json:"cvssV2"`
				Severity string `json:"severity"`
			} `json:"baseMetricV2"`
		} `json:"impact"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil
	}
	id := legacy.CVE.Meta.ID
	if id == "" {
		return nil
	}
	e := &NVDCVSSEntry{CVE: id}
	for _, d := range legacy.CVE.Description.DescriptionData {
		if d.Lang == "en" {
			e.Description = d.Value
			break
		}
	}
	if legacy.Impact.BaseMetricV3 != nil {
		v3 := legacy.Impact.BaseMetricV3.CVSSV3
		e.CVSS3Score = v3.BaseScore
		e.CVSS3Vector = v3.VectorString
		e.CVSS3Sev = v3.BaseSeverity
	}
	if legacy.Impact.BaseMetricV2 != nil {
		v2 := legacy.Impact.BaseMetricV2.CVSSV2
		e.CVSS2Score = v2.BaseScore
		e.CVSS2Vector = v2.VectorString
		e.CVSS2Sev = legacy.Impact.BaseMetricV2.Severity
	}
	return e
}

type cvssV3Metric struct {
	CVSSData struct {
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type cvssV2Metric struct {
	CVSSData struct {
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

func ScoreToSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	return ""
}

func applyCVSSv3(e *NVDCVSSEntry, metrics []cvssV3Metric) {
	for _, m := range metrics {
		if m.CVSSData.BaseScore <= 0 {
			continue
		}
		e.CVSS3Score = m.CVSSData.BaseScore
		e.CVSS3Vector = m.CVSSData.VectorString
		e.CVSS3Sev = m.CVSSData.BaseSeverity
		if e.CVSS3Sev == "" {
			e.CVSS3Sev = ScoreToSeverity(e.CVSS3Score)
		}
		return
	}
}

func applyCVSSv2(e *NVDCVSSEntry, metrics []cvssV2Metric) {
	for _, m := range metrics {
		if m.CVSSData.BaseScore <= 0 {
			continue
		}
		e.CVSS2Score = m.CVSSData.BaseScore
		e.CVSS2Vector = m.CVSSData.VectorString
		e.CVSS2Sev = m.BaseSeverity
		if e.CVSS2Sev == "" {
			e.CVSS2Sev = ScoreToSeverity(e.CVSS2Score)
		}
		return
	}
}

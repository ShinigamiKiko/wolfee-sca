package service

import (
	"context"
	"strings"

	"sca-go/internal/domain"
	"sca-go/internal/modules"
)

// A document that already carries findings is treated as the source of truth:
// the tool that produced it saw the project, and re-deriving its results with a
// weaker engine only loses information. Documents without findings are scanned
// the usual way.
func documentCarriesFindings(doc jobBOMDocument) bool {
	if len(doc.Vulnerabilities) > 0 {
		return true
	}
	for _, c := range doc.Components {
		if len(c.Vulnerabilities) > 0 {
			return true
		}
	}
	return false
}

func scanModeForDocument(doc jobBOMDocument) string {
	if documentCarriesFindings(doc) {
		return "sbom"
	}
	return "scanner"
}

func severityFromScore(score float64) string {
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
	return "UNKNOWN"
}

func normalizeSeverity(raw string, score float64) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	switch s {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return s
	case "NEGLIGIBLE", "INFO", "INFORMATIONAL", "NONE":
		return "LOW"
	case "MODERATE":
		return "MEDIUM"
	}
	return severityFromScore(score)
}

func componentVulnToDomain(v jobBOMComponentVuln) domain.Vulnerability {
	out := domain.Vulnerability{
		ID:          v.ID,
		CVE:         v.CVE,
		Aliases:     v.Aliases,
		Summary:     firstNonEmpty(v.Title, v.Summary),
		Details:     v.Description,
		Published:   v.Published,
		Severity:    normalizeSeverity(v.Severity, v.CVSS),
		CVSS3:       v.CVSS,
		CVSS3Vector: v.CVSSVector,
		EPSS:        v.EPSS,
		EPSSPct:     v.EPSSPercentile,
		InKEV:       v.InKEV,
		HasPoC:      len(v.PoCs) > 0,
	}
	if out.CVE == "" && strings.HasPrefix(strings.ToUpper(v.ID), "CVE-") {
		out.CVE = v.ID
	}
	if strings.HasPrefix(strings.ToUpper(v.ID), "GHSA-") {
		out.GHSA = v.ID
	}
	if len(v.Fixed) > 0 {
		out.FixedVersion = v.Fixed[0]
		out.Fix = v.Fixed[0]
		out.FixAvailable = true
	}
	if v.Reference != "" {
		out.Refs = []string{v.Reference}
	}
	for _, poc := range v.PoCs {
		out.PoCURLs = append(out.PoCURLs, domain.PoCURL{Name: poc, URL: poc})
	}
	return out
}

func documentVulnToDomain(v jobBOMDocumentVuln) domain.Vulnerability {
	out := domain.Vulnerability{
		ID:        v.ID,
		Summary:   v.Description,
		Details:   v.Detail,
		Published: v.Published,
	}
	if strings.HasPrefix(strings.ToUpper(v.ID), "CVE-") {
		out.CVE = v.ID
	}
	if strings.HasPrefix(strings.ToUpper(v.ID), "GHSA-") {
		out.GHSA = v.ID
	}
	// Ratings are ordered by preference in practice; the first one carrying a
	// score wins, and a severity-only rating still sets the label.
	for _, r := range v.Ratings {
		if out.CVSS3 == 0 && r.Score > 0 {
			out.CVSS3 = r.Score
			out.CVSS3Vector = r.Vector
		}
		if out.Severity == "" && strings.TrimSpace(r.Severity) != "" {
			out.Severity = normalizeSeverity(r.Severity, r.Score)
		}
	}
	if out.Severity == "" {
		out.Severity = severityFromScore(out.CVSS3)
	}
	for _, a := range v.Advisories {
		if a.URL != "" {
			out.Refs = append(out.Refs, a.URL)
		}
	}
	return out
}

// sbomVulnsByComponent maps every finding in the document onto the component it
// affects. Component-level entries belong to their component directly; top-level
// entries are matched through affects[].ref, which may name a bom-ref or a purl.
func sbomVulnsByComponent(doc jobBOMDocument) [][]domain.Vulnerability {
	out := make([][]domain.Vulnerability, len(doc.Components))
	indexByRef := make(map[string]int, len(doc.Components)*2)
	for i, c := range doc.Components {
		if c.BomRef != "" {
			indexByRef[c.BomRef] = i
		}
		if c.Purl != "" {
			indexByRef[c.Purl] = i
		}
	}

	for i, c := range doc.Components {
		for _, v := range c.Vulnerabilities {
			out[i] = append(out[i], componentVulnToDomain(v))
		}
	}

	for _, v := range doc.Vulnerabilities {
		converted := documentVulnToDomain(v)
		for _, aff := range v.Affects {
			idx, ok := indexByRef[aff.Ref]
			if !ok {
				continue
			}
			if containsVulnID(out[idx], converted) {
				continue
			}
			out[idx] = append(out[idx], converted)
		}
	}
	return out
}

func containsVulnID(list []domain.Vulnerability, v domain.Vulnerability) bool {
	want := strings.ToUpper(strings.TrimSpace(firstNonEmpty(v.ID, v.CVE)))
	if want == "" {
		return false
	}
	for _, existing := range list {
		if strings.EqualFold(strings.TrimSpace(existing.ID), want) ||
			strings.EqualFold(strings.TrimSpace(existing.CVE), want) {
			return true
		}
	}
	return false
}

// enrichSBOMVulns fills the exploitability signals the quality gate reads. The
// uploaded document is authoritative about *which* vulnerabilities exist; KEV,
// EPSS, PoC and CVSS come from local feeds, so thresholds like "block on KEV"
// keep working for documents whose producer did not supply them.
func (s *Service) enrichSBOMVulns(ctx context.Context, byComponent [][]domain.Vulnerability) {
	cveSet := map[string]struct{}{}
	for _, list := range byComponent {
		for _, v := range list {
			if v.CVE != "" {
				cveSet[v.CVE] = struct{}{}
			}
		}
	}
	if len(cveSet) == 0 {
		return
	}
	cves := make([]string, 0, len(cveSet))
	for cve := range cveSet {
		cves = append(cves, cve)
	}

	epss := modules.FetchEPSS(ctx, cves)
	kev, _ := modules.GetCisaKEV(ctx)
	cvss := modules.FetchCVSS(ctx, cves)
	pocs := modules.FetchPoCs(ctx, cves)

	for i := range byComponent {
		for j := range byComponent[i] {
			v := &byComponent[i][j]
			if v.CVE == "" {
				continue
			}
			if !v.InKEV {
				_, v.InKEV = kev[v.CVE]
			}
			if v.EPSS == 0 {
				if score := epss[v.CVE]; score != nil {
					v.EPSS, v.EPSSPct = score.EPSS, score.Percentile
				}
			}
			if v.CVSS3 == 0 {
				if entry := cvss[v.CVE]; entry != nil && entry.CVSS3 != nil {
					v.CVSS3 = entry.CVSS3.Score
					v.CVSS3Vector = entry.CVSS3.Vector
					if isUnknownSeverity(v.Severity) && entry.CVSS3.Severity != "" {
						v.Severity = strings.ToUpper(entry.CVSS3.Severity)
					}
				}
			}
			if !v.HasPoC {
				if list, ok := pocs[v.CVE]; ok && len(list) > 0 {
					v.HasPoC = true
					for _, poc := range list {
						v.PoCURLs = append(v.PoCURLs, domain.PoCURL{Name: poc.Name, URL: poc.URL, Stars: poc.Stars})
					}
				}
			}
			if isUnknownSeverity(v.Severity) {
				v.Severity = severityFromScore(v.CVSS3)
			}
		}
	}
}

func isUnknownSeverity(s string) bool {
	s = strings.ToUpper(strings.TrimSpace(s))
	return s == "" || s == "UNKNOWN" || s == "NONE"
}

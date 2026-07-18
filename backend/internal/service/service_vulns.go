package service

import (
	"context"
	"strings"

	"sca-go/internal/domain"
)

func (s *Service) GetVulnerabilityByUUID(ctx context.Context, vulnUUID string) (domain.Vulnerability, error) {
	projects, err := s.stores.Projects.List(ctx)
	if err != nil {
		return domain.Vulnerability{}, err
	}
	for _, p := range projects {
		if err := s.checkProjectAccess(ctx, p.UUID); err != nil {
			continue
		}
		findings, err := s.stores.Findings.ListByProject(ctx, p.UUID)
		if err != nil {
			continue
		}
		for _, f := range findings {
			if f.Vulnerability.ID == vulnUUID {
				return f.Vulnerability, nil
			}
		}
	}
	return domain.Vulnerability{}, ErrNotFound("vulnerability not found")
}

func deduplicateVulns(vulns []domain.Vulnerability) []domain.Vulnerability {
	canonical := make(map[string]*domain.Vulnerability)

	for i := range vulns {
		v := &vulns[i]

		ids := collectIDs(v)

		var existing *domain.Vulnerability
		for _, id := range ids {
			if c, ok := canonical[id]; ok {
				existing = c
				break
			}
		}

		if existing == nil {
			v.CanonicalID = canonicalVulnID(*v)
			v.Aliases = compactAliases(v.CanonicalID, ids)
			v.Aliases = stripPrimaryAliases(v, v.Aliases)
			v.Refs = uniqueStrings(v.Refs)
			v.PoCURLs = uniquePoCURLs(v.PoCURLs)
			for _, id := range ids {
				canonical[id] = v
			}
		} else {

			if len(v.Summary) > len(existing.Summary) {
				existing.Summary = v.Summary
			}
			if len(v.Details) > len(existing.Details) {
				existing.Details = v.Details
			}
			if existing.Published == "" {
				existing.Published = v.Published
			} else if v.Published != "" && v.Published < existing.Published {
				existing.Published = v.Published
			}
			if v.CVSS3 > existing.CVSS3 {
				existing.CVSS3 = v.CVSS3
				existing.CVSS3Vector = v.CVSS3Vector
			}
			if v.CVSS2 > existing.CVSS2 {
				existing.CVSS2 = v.CVSS2
				existing.CVSS2Vector = v.CVSS2Vector
			}
			if v.EPSS > existing.EPSS {
				existing.EPSS = v.EPSS
				existing.EPSSPct = v.EPSSPct
			}
			if v.InKEV {
				existing.InKEV = true
			}
			if v.HasPoC {
				existing.HasPoC = true
				existing.PoCURLs = uniquePoCURLs(append(existing.PoCURLs, v.PoCURLs...))
			}
			existing.Severity = pickStrongerSeverity(existing.Severity, v.Severity)
			if existing.CVE == "" {
				existing.CVE = v.CVE
			}
			if existing.GHSA == "" {
				existing.GHSA = v.GHSA
			}
			if existing.Fix == "" {
				existing.Fix = v.Fix
			}
			if existing.AffectsPkg == "" && v.AffectsPkg != "" {
				existing.AffectsPkg = v.AffectsPkg
				existing.AffectsVer = v.AffectsVer
				existing.AffectsSys = v.AffectsSys
			}
			existing.CanonicalID = canonicalVulnID(*existing)
			allIDs := append(ids, collectIDs(existing)...)
			existing.Aliases = compactAliases(existing.CanonicalID, allIDs)
			existing.Aliases = stripPrimaryAliases(existing, existing.Aliases)
			existing.Refs = uniqueStrings(append(existing.Refs, v.Refs...))
			for _, id := range ids {
				canonical[id] = existing
			}
		}
	}

	seen := make(map[*domain.Vulnerability]bool, len(canonical))
	out := make([]domain.Vulnerability, 0, len(canonical)/2+1)
	for i := range vulns {
		v := &vulns[i]
		ids := collectIDs(v)
		var rep *domain.Vulnerability
		for _, id := range ids {
			if c, ok := canonical[id]; ok {
				rep = c
				break
			}
		}
		if rep != nil && !seen[rep] {
			seen[rep] = true
			out = append(out, *rep)
		}
	}
	return out
}

func collectIDs(v *domain.Vulnerability) []string {
	ids := make([]string, 0, 4+len(v.Aliases))
	if v.ID != "" {
		ids = append(ids, v.ID)
	}
	if v.CVE != "" && v.CVE != v.ID {
		ids = append(ids, v.CVE)
	}
	if v.GHSA != "" && v.GHSA != v.ID {
		ids = append(ids, v.GHSA)
	}
	if v.CanonicalID != "" && v.CanonicalID != v.ID {
		ids = append(ids, v.CanonicalID)
	}
	for _, a := range v.Aliases {
		a = strings.TrimSpace(a)
		if a != "" {
			ids = append(ids, a)
		}
	}
	return uniqueStrings(ids)
}

func compactAliases(canonicalID string, ids []string) []string {
	canonicalUp := strings.ToUpper(strings.TrimSpace(canonicalID))
	out := make([]string, 0, len(ids))
	seen := map[string]bool{canonicalUp: true}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		key := strings.ToUpper(id)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, id)
	}
	return out
}

func stripPrimaryAliases(v *domain.Vulnerability, aliases []string) []string {
	deny := map[string]bool{}
	for _, id := range []string{v.ID, v.CVE, v.GHSA, v.CanonicalID} {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" {
			deny[id] = true
		}
	}
	out := make([]string, 0, len(aliases))
	for _, a := range aliases {
		if !deny[strings.ToUpper(strings.TrimSpace(a))] {
			out = append(out, a)
		}
	}
	return out
}

func uniqueStrings(ss []string) []string {
	seen := make(map[string]bool, len(ss))
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		k := strings.ToUpper(s)
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

func uniquePoCURLs(in []domain.PoCURL) []domain.PoCURL {
	seen := make(map[string]bool, len(in))
	out := make([]domain.PoCURL, 0, len(in))
	for _, p := range in {
		key := strings.ToLower(strings.TrimSpace(p.URL))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func canonicalVulnID(v domain.Vulnerability) string {
	for _, candidate := range []string{v.CVE, v.GHSA, v.ID, v.CanonicalID} {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" {
			return candidate
		}
	}
	return ""
}

func findingIdentityKey(f domain.Finding) string {
	v := canonicalVulnID(f.Vulnerability)
	c := strings.TrimSpace(f.ComponentPurl)
	if c == "" {
		c = strings.TrimSpace(f.ComponentName) + "@" + strings.TrimSpace(f.ComponentVersion)
	}
	return strings.ToUpper(v) + "::" + strings.ToLower(c)
}

func pickStrongerSeverity(current, candidate string) string {
	score := map[string]int{
		"CRITICAL": 5,
		"HIGH":     4,
		"MEDIUM":   3,
		"LOW":      2,
		"UNKNOWN":  1,
		"":         0,
	}
	cur := strings.ToUpper(strings.TrimSpace(current))
	cand := strings.ToUpper(strings.TrimSpace(candidate))
	if score[cand] > score[cur] {
		return cand
	}
	if cur == "" {
		return "UNKNOWN"
	}
	return cur
}

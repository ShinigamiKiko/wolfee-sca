package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/modules"
	"sca-go/internal/scanner"
)

type ScannerAdapter struct{}

func NewScannerAdapter() *ScannerAdapter { return &ScannerAdapter{} }

func (a *ScannerAdapter) Scan(ctx context.Context, system, name, version string) (ScanResult, error) {
	start := time.Now()
	result, err := scanner.Scan(ctx, system, name, version)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			fmt.Printf("[scanner-adapter] timeout/cancel pkg=%s/%s@%s took=%s err=%v\n",
				system, name, version, time.Since(start).Round(time.Millisecond), err)
		}
		fmt.Printf("[scanner-adapter] pkg=%s/%s@%s took=%s err=%v vulns=%d deps=%d\n",
			system, name, version, time.Since(start).Round(time.Millisecond), err, 0, 0)
		return ScanResult{}, fmt.Errorf("scan %s/%s@%s: %w", system, name, version, err)
	}
	rawVulns := 0
	for _, d := range result.Deps {
		rawVulns += len(d.Vulns)
	}
	fmt.Printf("[scanner-adapter] pkg=%s/%s@%s took=%s err=%v vulns=%d deps=%d\n",
		system, name, version, time.Since(start).Round(time.Millisecond), nil, rawVulns, len(result.Deps))

	var vulns []domain.Vulnerability
	for _, dep := range result.Deps {
		for _, v := range dep.Vulns {
			dv := domain.Vulnerability{
				ID:           v.ID,
				CVE:          v.CVE,
				Summary:      v.Summary,
				Details:      v.Details,
				Published:    v.Published,
				Severity:     v.Severity,
				InKEV:        v.InKEV,
				HasPoC:       len(v.PoCs) > 0,
				Fix:          v.Fix,
				FixedVersion: v.FixedVersion,
				Aliases:      v.Aliases,
				Refs:         v.Refs,
				AffectsPkg:   dep.Name,
				AffectsVer:   dep.Version,
				AffectsSys:   dep.System,
			}
			if v.CVSS != nil {
				if v.CVSS.CVSS3 != nil {
					dv.CVSS3 = v.CVSS.CVSS3.Score
					dv.CVSS3Vector = v.CVSS.CVSS3.Vector
				}
				if v.CVSS.CVSS2 != nil {
					dv.CVSS2 = v.CVSS.CVSS2.Score
					dv.CVSS2Vector = v.CVSS.CVSS2.Vector
				}
			}
			if dv.CVSS3 == 0 && v.CVSSScore > 0 {
				if v.CVSSVersion == "2.0" {
					dv.CVSS2 = v.CVSSScore
					dv.CVSS2Vector = v.CVSSVector
				} else {
					dv.CVSS3 = v.CVSSScore
					dv.CVSS3Vector = v.CVSSVector
				}
			}
			if dv.CVSS3Scope == "" && dv.CVSS3Vector != "" {
				dv.CVSS3Scope = cvssScopeFromVector(dv.CVSS3Vector)
			}
			if dv.CVSS4Scope == "" && dv.CVSS4Vector != "" {
				dv.CVSS4Scope = cvssScopeFromVector(dv.CVSS4Vector)
			}
			if v.EPSS != nil {
				dv.EPSS = v.EPSS.EPSS
				dv.EPSSPct = v.EPSS.Percentile
			}
			for _, poc := range v.PoCs {
				dv.PoCURLs = append(dv.PoCURLs, domain.PoCURL{
					Name:  poc.Name,
					URL:   poc.URL,
					Stars: poc.Stars,
				})
			}
			dv.IsMalware = v.IsMalware
			dv.MalwareRef = v.MalwareRef
			for _, alias := range v.Aliases {
				if len(alias) > 5 && alias[:5] == "GHSA-" {
					dv.GHSA = alias
					break
				}
			}
			vulns = append(vulns, dv)
		}
	}

	deps := make([]ScannedDepInfo, 0, len(result.Deps))
	for _, d := range result.Deps {
		deps = append(deps, ScannedDepInfo{
			Name:     d.Name,
			Version:  d.Version,
			Purl:     modules.BuildPURL(d.Dependency),
			Relation: d.Relation,
			Parents:  d.Parents,
		})
	}

	malSources := make([]string, 0, len(result.Malware.Sources))
	for _, s := range result.Malware.Sources {
		malSources = append(malSources, s.Name)
	}

	return ScanResult{
		Vulnerabilities: vulns,
		Toxic:           result.Toxic.Found,
		ToxicType:       result.Toxic.ProblemType,
		ToxicDesc:       result.Toxic.Description,
		ToxicCommit:     result.Toxic.CommitLink,
		Malware:         result.Malware.Found,
		MalwareID:       result.Malware.ID,
		MalwareRef:      result.Malware.Reference,
		MalwareSummary:  result.Malware.Summary,
		MalwareSources:  malSources,
		MalwareMismatch: result.Malware.Discrepancy,
		IsDeprecated:    result.Info.IsDeprecated,
		Licenses:        result.Info.Licenses,
		ResolvedVersion: result.ResolvedVersion,
		Deps:            deps,
	}, nil
}

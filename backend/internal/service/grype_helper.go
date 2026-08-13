package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"sca-go/internal/domain"
)

var cveIDRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

func grypeHelperEnabled() bool {
	v := strings.TrimSpace(os.Getenv("WOLFEE_GRYPE_HELPER"))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

type grypeMatch struct {
	Vulnerability struct {
		ID          string `json:"id"`
		DataSource  string `json:"dataSource"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
		Fix         struct {
			State    string   `json:"state"`
			Versions []string `json:"versions"`
		} `json:"fix"`
		CVSS []struct {
			Vector  string `json:"vector"`
			Version string `json:"version"`
			Metrics struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"metrics"`
		} `json:"cvss"`
		EPSS []struct {
			CVE        string  `json:"cve"`
			EPSS       float64 `json:"epss"`
			Percentile float64 `json:"percentile"`
			Date       string  `json:"date"`
		} `json:"epss"`
		URLs []string `json:"urls"`
		CWEs []struct {
			CWE string `json:"cwe"`
		} `json:"cwes"`
	} `json:"vulnerability"`
	RelatedVulnerabilities []struct {
		ID       string   `json:"id"`
		Severity string   `json:"severity"`
		URLs     []string `json:"urls"`
		EPSS     []struct {
			CVE        string  `json:"cve"`
			EPSS       float64 `json:"epss"`
			Percentile float64 `json:"percentile"`
			Date       string  `json:"date"`
		} `json:"epss"`
		CVSS []struct {
			Source  string `json:"source"`
			Version string `json:"version"`
			Vector  string `json:"vector"`
			Metrics struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"metrics"`
		} `json:"cvss"`
	} `json:"relatedVulnerabilities"`
	Artifact struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"artifact"`
}

type grypeOutput struct {
	Matches []grypeMatch `json:"matches"`
}

func runGrypeOnSBOM(ctx context.Context, bomUUID string, raw []byte) ([]domain.Finding, int, error) {
	bin, err := ensureGrypeBinary(ctx)
	if err != nil {
		return nil, 0, err
	}
	tmpDir, err := os.MkdirTemp("", "wolfee-grype-*")
	if err != nil {
		return nil, 0, fmt.Errorf("mk temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	sbomPath := filepath.Join(tmpDir, "sbom.json")
	if err := os.WriteFile(sbomPath, raw, 0o600); err != nil {
		return nil, 0, fmt.Errorf("write temp sbom: %w", err)
	}

	baseArgs := []string{"sbom:" + sbomPath, "-o", "json", "--add-cpes-if-none"}
	withDBEnv := append(os.Environ(),
		"GRYPE_CHECK_FOR_APP_UPDATE=false",
		"GRYPE_DB_CACHE_DIR="+grypeDBDir(),
	)
	parsed, err := execGrypeJSON(ctx, bin, baseArgs, withDBEnv)
	if err != nil {
		return nil, 0, err
	}
	if len(parsed.Matches) == 0 {
		defaultEnv := append(os.Environ(), "GRYPE_CHECK_FOR_APP_UPDATE=false")
		retryParsed, retryErr := execGrypeJSON(ctx, bin, baseArgs, defaultEnv)
		if retryErr != nil {
			return nil, 0, fmt.Errorf("grype fallback failed: %w", retryErr)
		} else {
			parsed = retryParsed
		}
	}

	findings := make([]domain.Finding, 0, len(parsed.Matches))
	for _, m := range parsed.Matches {
		name, version := artifactIdentity(m.Artifact.Name, m.Artifact.Version, m.Artifact.PURL)
		vulnID := strings.TrimSpace(m.Vulnerability.ID)
		if vulnID == "" && len(m.RelatedVulnerabilities) > 0 {
			vulnID = strings.TrimSpace(m.RelatedVulnerabilities[0].ID)
		}
		aliases := make([]string, 0, len(m.RelatedVulnerabilities))
		for _, rv := range m.RelatedVulnerabilities {
			if s := strings.TrimSpace(rv.ID); s != "" {
				aliases = append(aliases, s)
			}
		}
		refs := make([]string, 0, len(m.Vulnerability.URLs))
		for _, u := range m.Vulnerability.URLs {
			if s := strings.TrimSpace(u); s != "" {
				refs = append(refs, s)
			}
		}
		v := domain.Vulnerability{
			ID:         vulnID,
			Summary:    strings.TrimSpace(m.Vulnerability.Description),
			Details:    strings.TrimSpace(m.Vulnerability.Description),
			Severity:   strings.ToUpper(strings.TrimSpace(m.Vulnerability.Severity)),
			Fix:        strings.Join(m.Vulnerability.Fix.Versions, ", "),
			Aliases:    aliases,
			Refs:       refs,
			AffectsPkg: name,
			AffectsVer: version,
			FromGrype:  true,
		}
		if v.Severity == "" {
			v.Severity = "UNKNOWN"
		}
		if strings.HasPrefix(v.ID, "CVE-") {
			v.CVE = v.ID
		}
		if strings.HasPrefix(v.ID, "GHSA-") {
			v.GHSA = v.ID
		}
		for _, rv := range m.RelatedVulnerabilities {
			id := strings.TrimSpace(rv.ID)
			if id == "" {
				for _, u := range rv.URLs {
					if v.CVE == "" {
						if c := cveIDRe.FindString(strings.ToUpper(strings.TrimSpace(u))); c != "" {
							v.CVE = c
						}
					}
				}
			} else {
				if v.CVE == "" && strings.HasPrefix(id, "CVE-") {
					v.CVE = id
				}
				if v.GHSA == "" && strings.HasPrefix(id, "GHSA-") {
					v.GHSA = id
				}
			}
			for _, e := range rv.EPSS {
				score := e.EPSS
				if score > v.EPSS {
					v.EPSS = score
					v.EPSSPct = e.Percentile
				} else if v.EPSSPct <= 0 && e.Percentile > 0 {
					v.EPSSPct = e.Percentile
				}
				if v.CVE == "" {
					if cve := strings.TrimSpace(e.CVE); strings.HasPrefix(cve, "CVE-") {
						v.CVE = cve
					}
				}
			}
		}
		for _, cvss := range m.Vulnerability.CVSS {
			if cvss.Metrics.BaseScore <= 0 {
				continue
			}
			applyGrypeCVSS(&v, cvss.Version, cvss.Vector, cvss.Metrics.BaseScore)
		}
		for _, rv := range m.RelatedVulnerabilities {
			for _, cvss := range rv.CVSS {
				score := cvss.Metrics.BaseScore
				if score <= 0 {
					continue
				}
				src := strings.ToLower(strings.TrimSpace(cvss.Source))
				if src != "" && !strings.Contains(src, "nvd") {
					continue
				}
				applyGrypeCVSS(&v, cvss.Version, cvss.Vector, score)
			}
		}
		for _, e := range m.Vulnerability.EPSS {
			score := e.EPSS
			if score > v.EPSS {
				v.EPSS = score
				v.EPSSPct = e.Percentile
			} else if v.EPSSPct <= 0 && e.Percentile > 0 {
				v.EPSSPct = e.Percentile
			}
			if v.CVE == "" {
				if cve := strings.TrimSpace(e.CVE); strings.HasPrefix(cve, "CVE-") {
					v.CVE = cve
				}
			}
		}
		fixVer, fixAvail := extractFixVersion(v.Fix)
		v.FixedVersion = fixVer
		v.FixAvailable = fixAvail
		if v.ID == "" || v.AffectsPkg == "" {
			continue
		}
		findings = append(findings, domain.Finding{
			ComponentName:     v.AffectsPkg,
			ComponentVersion:  v.AffectsVer,
			ComponentPurl:     strings.TrimSpace(m.Artifact.PURL),
			ComponentRelation: "transitive",
			Gate:              "pass",
			PolicyAction:      "allow",
			PolicyWhy:         "grype helper is non-blocking",
			Vulnerability:     v,
		})
	}
	return findings, len(parsed.Matches), nil
}

func execGrypeJSON(ctx context.Context, bin string, args []string, env []string) (grypeOutput, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if len(env) > 0 {
		cmd.Env = env
	}
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			stderrLen := min(2000, len(ee.Stderr))
			stderr = string(ee.Stderr[:stderrLen])
		}
		return grypeOutput{}, fmt.Errorf("grype failed: %w stderr_head=%q", err, stderr)
	}
	var parsed grypeOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		return grypeOutput{}, fmt.Errorf("decode grype json: %w", err)
	}
	return parsed, nil
}

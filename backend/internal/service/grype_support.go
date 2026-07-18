package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"sca-go/internal/domain"
)

func artifactIdentity(name, version, purl string) (string, string) {
	n := strings.TrimSpace(name)
	v := strings.TrimSpace(version)
	if n != "" {
		return n, v
	}
	pp := strings.TrimSpace(purl)
	if !strings.HasPrefix(pp, "pkg:") {
		return n, v
	}
	body := strings.TrimPrefix(pp, "pkg:")
	parts := strings.SplitN(body, "/", 2)
	if len(parts) < 2 {
		return n, v
	}
	nv := parts[1]
	if at := strings.LastIndex(nv, "@"); at >= 0 {
		if n == "" {
			n = strings.TrimSpace(nv[:at])
		}
		if v == "" {
			v = strings.TrimSpace(nv[at+1:])
		}
	}
	n = strings.ReplaceAll(strings.ReplaceAll(n, "%40", "@"), "%2F", "/")
	return n, v
}

func applyGrypeCVSS(v *domain.Vulnerability, version, vector string, score float64) {
	if v == nil || score <= 0 {
		return
	}
	ver := strings.TrimSpace(version)
	vec := strings.TrimSpace(vector)
	switch {
	case strings.HasPrefix(ver, "2"):
		if v.CVSS2 == 0 || score > v.CVSS2 {
			v.CVSS2 = score
			v.CVSS2Vector = vec
		}
	case strings.HasPrefix(ver, "4"):
		if v.CVSS4 == 0 || score > v.CVSS4 {
			v.CVSS4 = score
			v.CVSS4Vector = vec
			v.CVSS4Scope = cvssScopeFromVector(vec)
		}
	default:
		if v.CVSS3 == 0 || score > v.CVSS3 {
			v.CVSS3 = score
			v.CVSS3Vector = vec
			v.CVSS3Scope = cvssScopeFromVector(vec)
		}
	}
}

func cvssScopeFromVector(vec string) string {
	vec = strings.TrimSpace(vec)
	if vec == "" {
		return ""
	}
	upper := strings.ToUpper(vec)
	parts := strings.Split(upper, "/")
	if len(parts) == 0 {
		return ""
	}
	header := parts[0]
	metrics := map[string]string{}
	for _, p := range parts[1:] {
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 {
			continue
		}
		metrics[kv[0]] = kv[1]
	}
	switch {
	case strings.HasPrefix(header, "CVSS:3"):
		switch metrics["S"] {
		case "U":
			return "Unchanged"
		case "C":
			return "Changed"
		}
	case strings.HasPrefix(header, "CVSS:4"):
		sc, si, sa := metrics["SC"], metrics["SI"], metrics["SA"]
		if sc == "" && si == "" && sa == "" {
			return ""
		}
		changed := func(m string) bool { return m == "L" || m == "H" }
		if changed(sc) || changed(si) || changed(sa) {
			return "Changed"
		}
		if sc == "N" && si == "N" && sa == "N" {
			return "Unchanged"
		}
	}
	return ""
}

func ensureGrypeBinary(ctx context.Context) (string, error) {
	_ = ctx
	binPath := strings.TrimSpace(os.Getenv("WOLFEE_GRYPE_BIN"))
	if binPath == "" {
		binPath = "/usr/local/bin/grype"
	}
	st, err := os.Stat(binPath)
	if err != nil {
		return "", fmt.Errorf("grype binary not found at %s (install it in image or set WOLFEE_GRYPE_BIN): %w", binPath, err)
	}
	if st.Mode()&0o111 == 0 {
		return "", fmt.Errorf("grype binary is not executable: %s", binPath)
	}
	fmt.Printf("[worker][grype] using image binary: %s\n", binPath)
	versionCmd := exec.CommandContext(ctx, binPath, "version")
	versionOut, versionErr := versionCmd.CombinedOutput()
	if versionErr != nil {
		fmt.Printf("[worker][grype] version check failed err=%v out=%s\n", versionErr, string(versionOut))
	} else {
		fmt.Printf("[worker][grype] version=%s\n", strings.TrimSpace(string(versionOut)))
	}
	return binPath, nil
}

func grypeDBDir() string {
	if v := strings.TrimSpace(os.Getenv("WOLFEE_GRYPE_DB_DIR")); v != "" {
		return v
	}
	return "/data/grype/db"
}

func mergeGrypeEnrichment(dst *domain.Finding, src domain.Finding) bool {
	if dst == nil {
		return false
	}
	changed := false
	v := &dst.Vulnerability
	sv := src.Vulnerability
	if v.CVE == "" {
		if c := strings.TrimSpace(sv.CVE); c != "" {
			v.CVE = c
			changed = true
		} else {
			for _, ref := range sv.Refs {
				if c := cveIDRe.FindString(strings.ToUpper(ref)); c != "" {
					v.CVE = c
					changed = true
					break
				}
			}
		}
	}
	if v.GHSA == "" {
		if g := strings.TrimSpace(sv.GHSA); g != "" {
			v.GHSA = g
			changed = true
		}
	}
	if sv.EPSS > v.EPSS {
		v.EPSS = sv.EPSS
		if sv.EPSSPct > 0 {
			v.EPSSPct = sv.EPSSPct
		}
		changed = true
	} else if v.EPSSPct <= 0 && sv.EPSSPct > 0 {
		v.EPSSPct = sv.EPSSPct
		changed = true
	}
	if sv.CVSS3 > v.CVSS3 {
		v.CVSS3 = sv.CVSS3
		v.CVSS3Vector = sv.CVSS3Vector
		v.CVSS3Scope = sv.CVSS3Scope
		changed = true
	} else if v.CVSS3Scope == "" && sv.CVSS3Scope != "" {
		v.CVSS3Scope = sv.CVSS3Scope
		changed = true
	}
	if sv.CVSS2 > v.CVSS2 {
		v.CVSS2 = sv.CVSS2
		v.CVSS2Vector = sv.CVSS2Vector
		changed = true
	}
	if sv.CVSS4 > v.CVSS4 {
		v.CVSS4 = sv.CVSS4
		v.CVSS4Vector = sv.CVSS4Vector
		v.CVSS4Scope = sv.CVSS4Scope
		changed = true
	} else if v.CVSS4Scope == "" && sv.CVSS4Scope != "" {
		v.CVSS4Scope = sv.CVSS4Scope
		changed = true
	}
	if v.Fix == "" && sv.Fix != "" {
		v.Fix = sv.Fix
		changed = true
	}
	if v.FixedVersion == "" && sv.FixedVersion != "" {
		v.FixedVersion = sv.FixedVersion
		v.FixAvailable = sv.FixAvailable
		changed = true
	}
	if len(sv.Aliases) > 0 {
		seen := map[string]bool{}
		for _, a := range v.Aliases {
			seen[strings.ToUpper(strings.TrimSpace(a))] = true
		}
		for _, a := range sv.Aliases {
			k := strings.ToUpper(strings.TrimSpace(a))
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			v.Aliases = append(v.Aliases, a)
			changed = true
		}
	}
	if len(sv.Refs) > 0 {
		seen := map[string]bool{}
		for _, r := range v.Refs {
			seen[strings.TrimSpace(r)] = true
		}
		for _, r := range sv.Refs {
			r = strings.TrimSpace(r)
			if r == "" || seen[r] {
				continue
			}
			seen[r] = true
			v.Refs = append(v.Refs, r)
			changed = true
		}
	}
	if !v.FromGrype && sv.FromGrype {
		v.FromGrype = true
		changed = true
	}
	return changed
}

func findingKeys(pkg, ver string, v domain.Vulnerability) []string {
	base := pkg + "@" + ver + "|"
	out := []string{}
	push := func(id string) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" {
			return
		}
		if strings.HasPrefix(id, "CWE-") {
			return
		}
		out = append(out, base+id)
	}
	push(v.ID)
	push(v.CVE)
	push(v.GHSA)
	for _, a := range v.Aliases {
		push(a)
	}
	return out
}

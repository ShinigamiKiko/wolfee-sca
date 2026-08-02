package modules

import (
	"context"
	"strconv"
	"strings"
)

type packageVersion struct {
	major, minor, patch int
	pre                 []string
}

func parsePackageVersion(raw string) (packageVersion, bool) {
	v := strings.TrimSpace(raw)
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	parts := strings.SplitN(v, "-", 2)
	numbers := strings.Split(parts[0], ".")
	if len(numbers) == 0 || len(numbers) > 3 {
		return packageVersion{}, false
	}
	var out packageVersion
	values := []*int{&out.major, &out.minor, &out.patch}
	for i, part := range numbers {
		if part == "" || strings.EqualFold(part, "x") || part == "*" {
			return packageVersion{}, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return packageVersion{}, false
		}
		*values[i] = n
	}
	if len(parts) == 2 && parts[1] != "" {
		out.pre = strings.Split(parts[1], ".")
		for _, identifier := range out.pre {
			if identifier == "" {
				return packageVersion{}, false
			}
		}
	}
	return out, true
}

func comparePackageVersions(a, b packageVersion) int {
	for _, pair := range [][2]int{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	if len(a.pre) == 0 && len(b.pre) == 0 {
		return 0
	}
	if len(a.pre) == 0 {
		return 1
	}
	if len(b.pre) == 0 {
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		av, bv := a.pre[i], b.pre[i]
		an, aerr := strconv.Atoi(av)
		bn, berr := strconv.Atoi(bv)
		switch {
		case aerr == nil && berr == nil:
			if an < bn {
				return -1
			}
			if an > bn {
				return 1
			}
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		case av < bv:
			return -1
		case av > bv:
			return 1
		}
	}
	if len(a.pre) < len(b.pre) {
		return -1
	}
	if len(a.pre) > len(b.pre) {
		return 1
	}
	return 0
}

func versionSatisfiesRange(version, rawRange string) bool {
	current, ok := parsePackageVersion(version)
	if !ok {
		return false
	}
	for _, alternative := range strings.Split(rawRange, "||") {
		if satisfiesRangeAlternative(current, strings.TrimSpace(alternative)) {
			return true
		}
	}
	return false
}

func satisfiesRangeAlternative(current packageVersion, alternative string) bool {
	if alternative == "" || alternative == "*" {
		return true
	}
	tokens := strings.Fields(strings.ReplaceAll(alternative, ",", " "))
	if len(tokens) == 0 {
		return true
	}
	// GitHub ranges sometimes put whitespace between the operator and version.
	// Join those tokens before evaluating the constraint.
	joined := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		if (tokens[i] == "<" || tokens[i] == "<=" || tokens[i] == ">" || tokens[i] == ">=" || tokens[i] == "=") && i+1 < len(tokens) {
			joined = append(joined, tokens[i]+tokens[i+1])
			i++
			continue
		}
		joined = append(joined, tokens[i])
	}
	tokens = joined
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if i+2 < len(tokens) && tokens[i+1] == "-" {
			low, lowOK := parsePackageVersion(token)
			high, highOK := parsePackageVersion(tokens[i+2])
			if !lowOK || !highOK || comparePackageVersions(current, low) < 0 || comparePackageVersions(current, high) > 0 {
				return false
			}
			i += 2
			continue
		}
		op := "="
		for _, candidate := range []string{"<=", ">=", "<", ">", "="} {
			if strings.HasPrefix(token, candidate) {
				op = candidate
				token = strings.TrimSpace(strings.TrimPrefix(token, candidate))
				break
			}
		}
		wanted, wantedOK := parsePackageVersion(token)
		if !wantedOK {
			return false
		}
		cmp := comparePackageVersions(current, wanted)
		switch op {
		case "<":
			if cmp >= 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case ">=":
			if cmp < 0 {
				return false
			}
		case "=":
			if cmp != 0 {
				return false
			}
		}
	}
	return true
}

// FilterVulnsForVersion is the single final gate before scanner enrichment.
// Sources without range evidence are left untouched because their own query
// contract (for example Sonatype) already performs the version lookup.
func FilterVulnsForVersion(vulns []Vuln, version string) []Vuln {
	if strings.TrimSpace(version) == "" {
		return vulns
	}
	// Four-segment releases (1.11.99.2) and registry-specific strings like
	// dev-master never parse, so every range comparison below would answer
	// "no match" and drop findings the source already version-matched. Unknown
	// versions keep everything — the source's own filtering is the better
	// evidence than our failure to parse.
	if _, ok := parsePackageVersion(version); !ok {
		return vulns
	}
	out := make([]Vuln, 0, len(vulns))
	for _, vuln := range vulns {
		if len(vuln.VersionRanges) == 0 && len(vuln.AffectedVersions) == 0 {
			out = append(out, vuln)
			continue
		}
		matched := anyExactVersionMatches(version, vuln.AffectedVersions)
		if !matched {
			matched = anyVersionRangeMatches(version, vuln.VersionRanges)
		}
		if matched {
			out = append(out, vuln)
		}
	}
	return out
}

// FixedVersionForVuln returns a source-backed upgrade boundary for lifecycle
// records that disappeared from a newer BOM. It intentionally returns a
// boundary (">0.2.0") when the source only provides last_affected metadata.
func FixedVersionForVuln(ctx context.Context, id string) string {
	v := FetchOSVVulnByIDOrAlias(ctx, id)
	if v == nil {
		return ""
	}
	if v.FixedVersion != "" {
		return v.FixedVersion
	}
	for _, raw := range v.VersionRanges {
		for _, token := range strings.Fields(raw) {
			if strings.HasPrefix(token, "<") {
				if strings.HasPrefix(token, "<=") {
					return ">" + strings.TrimPrefix(token, "<=")
				}
				return strings.TrimPrefix(token, "<")
			}
		}
	}
	return ""
}

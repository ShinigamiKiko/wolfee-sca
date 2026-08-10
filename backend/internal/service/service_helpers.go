package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	versionTokenRe = regexp.MustCompile(`\bv?(\d+\.\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.]+)?)\b`)

	comparatorRe = regexp.MustCompile(`[><=~^]`)

	noFixPhrases = []string{
		"no fix", "no fixes", "no patch", "no update",
		"not fixed", "not patched", "won't fix", "wontfix",
		"no fix planned", "no fix available", "not planned",
		"fix not available", "will not fix",
	}

	rangePhrases = []string{
		" or later", " and later", " or above", " and above",
		" or higher", " and higher", " or newer", " and newer",
		" or greater", " and greater",
		"before ", " prior to ", " earlier than ",
	}

	unknownPhrases = []string{
		"unknown", "tbd", "to be determined", "unreleased",
		"pending", "in progress", "not released",
	}
)

func extractFixVersion(fix string) (string, bool) {
	fix = strings.TrimSpace(fix)
	if fix == "" {
		return "", false
	}
	lower := strings.ToLower(fix)

	for _, phrase := range noFixPhrases {
		if strings.Contains(lower, phrase) {
			return "", false
		}
	}
	for _, phrase := range unknownPhrases {
		if strings.Contains(lower, phrase) {
			return "", false
		}
	}
	for _, phrase := range rangePhrases {
		if strings.Contains(lower, phrase) {
			return "", false
		}
	}

	allMatches := versionTokenRe.FindAllStringIndex(fix, -1)
	if len(allMatches) == 0 {
		return "", false
	}

	var candidates []string
	for _, loc := range allMatches {
		start, end := loc[0], loc[1]
		token := fix[start:end]

		prefix := strings.TrimSpace(fix[:start])
		if len(prefix) > 0 && comparatorRe.MatchString(string(prefix[len(prefix)-1])) {
			continue
		}
		if comparatorRe.MatchString(string(token[0])) {
			continue
		}
		token = strings.TrimRight(token, ",;. ")
		if token != "" {
			candidates = append(candidates, token)
		}
	}

	if len(candidates) == 0 {
		return "", false
	}
	if len(candidates) == 1 {
		return candidates[0], true
	}

	return lowestSemver(candidates), true
}

func lowestSemver(versions []string) string {
	best := versions[0]
	bestParts := semverParts(best)
	for _, v := range versions[1:] {
		parts := semverParts(v)
		if semverLess(parts, bestParts) {
			best = v
			bestParts = parts
		}
	}
	return best
}

func semverParts(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.SplitN(v, ".", 3)
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		fmt.Sscanf(parts[i], "%d", &out[i])
	}
	return out
}

func semverLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func slugify(name string) string {
	var buf strings.Builder
	lastWasDash := true
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			buf.WriteRune(r)
			lastWasDash = false
		case r == '-' || r == '_' || r == ' ' || r == '.' || r == '/':
			if !lastWasDash {
				buf.WriteByte('-')
				lastWasDash = true
			}
		}
	}
	s := strings.TrimRight(buf.String(), "-")
	if s == "" {
		s = "project"
	}
	return s
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// isOSPackagePurl reports whether a purl describes an operating-system package.
// Those belong to a container report, not to a dependency SBOM, and the scanner
// deliberately does not resolve them here.
func isOSPackagePurl(purl string) bool {
	rest := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(purl)), "pkg:")
	for _, prefix := range []string{"deb/", "rpm/", "apk/", "alpm/"} {
		if strings.HasPrefix(rest, prefix) {
			return true
		}
	}
	return false
}

func parsePurl(purl string) (system, name, version string, ok bool) {
	if !strings.HasPrefix(purl, "pkg:") {
		return "", "", "", false
	}
	if i := strings.Index(purl, "#"); i >= 0 {
		purl = purl[:i]
	}
	if i := strings.Index(purl, "?"); i >= 0 {
		purl = purl[:i]
	}

	rest := strings.TrimPrefix(purl, "pkg:")
	slash := strings.Index(rest, "/")
	if slash <= 0 {
		return "", "", "", false
	}
	pType := strings.ToLower(rest[:slash])
	rest = rest[slash+1:]

	at := strings.LastIndex(rest, "@")
	if at >= 0 {
		version = rest[at+1:]
		name = rest[:at]
	} else {
		name = rest
		version = ""
	}

	typeMap := map[string]string{
		"npm":       "NPM",
		"maven":     "MAVEN",
		"pypi":      "PYPI",
		"gem":       "RUBYGEMS",
		"golang":    "GO",
		"cargo":     "CARGO",
		"nuget":     "NUGET",
		"composer":  "PACKAGIST",
		"swift":     "SWIFT",
		"cocoapods": "COCOAPODS",
	}
	system, ok = typeMap[pType]
	if !ok {
		return "", "", "", false
	}

	name = strings.ReplaceAll(name, "%40", "@")
	name = strings.ReplaceAll(name, "%2F", "/")
	name = strings.ReplaceAll(name, "%2f", "/")

	if pType == "maven" {
		name = strings.ReplaceAll(name, "/", ":")
	}

	if name == "" {
		return "", "", "", false
	}
	return system, name, version, true
}

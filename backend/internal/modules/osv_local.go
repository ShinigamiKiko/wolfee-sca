package modules

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"sca-go/internal/modules/localdata"
)

var sevOrder = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "NONE"}

var (
	osvIndexOnce sync.Once
	osvIndex     map[string][]osvVuln
	osvIDIndex   map[string]*osvVuln
)

func buildOSVIndex() map[string][]osvVuln {
	idx := make(map[string][]osvVuln)
	byID := make(map[string]*osvVuln)

	type job struct {
		path string
		dir  string
	}
	jobs := make(chan job, 1024)

	workers := runtime.GOMAXPROCS(0)
	if workers < 4 {
		workers = 4
	}
	if workers > 16 {
		workers = 16
	}

	var mu sync.Mutex
	counts := make(map[string]int)

	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := range jobs {
				b, err := os.ReadFile(j.path)
				if err != nil {
					continue
				}
				var v osvVuln
				if err := json.Unmarshal(b, &v); err != nil {
					continue
				}
				vcp := v
				mu.Lock()
				for _, aff := range v.Affected {
					name := strings.ToLower(aff.Package.Name)
					if name == "" {
						continue
					}
					eco := strings.ToLower(aff.Package.Ecosystem)
					key := eco + ":" + name
					idx[key] = append(idx[key], v)
				}
				if id := strings.ToUpper(strings.TrimSpace(vcp.ID)); id != "" {
					if _, exists := byID[id]; !exists {
						byID[id] = &vcp
					}
				}
				for _, a := range vcp.Aliases {
					if a = strings.ToUpper(strings.TrimSpace(a)); a != "" {
						if _, exists := byID[a]; !exists {
							byID[a] = &vcp
						}
					}
				}
				counts[j.dir]++
				mu.Unlock()
			}
		}()
	}

	seenDirs := make(map[string]bool)
	for _, dir := range localdata.EcosystemDir {
		if seenDirs[dir] {
			continue
		}
		seenDirs[dir] = true
		fullDir := localdata.OSVDir(dir)
		entries, err := os.ReadDir(fullDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			jobs <- job{path: fullDir + "/" + e.Name(), dir: dir}
		}
	}
	close(jobs)
	wg.Wait()

	for dir, c := range counts {
		if c > 0 {
			fmt.Printf("[OSV-local] %s: %d vuln files\n", dir, c)
		}
	}
	osvIDIndex = byID
	return idx
}

func getOSVIndex() map[string][]osvVuln {
	osvIndexOnce.Do(func() {
		osvIndex = buildOSVIndex()
		fmt.Printf("[OSV-local] index ready: %d package keys, %d id/alias keys\n", len(osvIndex), len(osvIDIndex))
		if len(osvIndex) == 0 {
			if !externalDepsEnabled() {
				fmt.Printf("[OSV-local] ⚠️  WARNING: local OSV index is empty AND external deps are disabled.\n")
				fmt.Printf("[OSV-local] ⚠️  The scanner will find ZERO vulnerabilities until either:\n")
				fmt.Printf("[OSV-local] ⚠️    (a) OSV data is baked into the image at /data/osv/<ecosystem>/*.json\n")
				fmt.Printf("[OSV-local] ⚠️    (b) WOLFEE_DEPS_EXTERNAL=true is set to enable online OSV API\n")
				fmt.Printf("[OSV-local] ⚠️  Check Dockerfile 'OSV — npm/pypi/maven/...' steps ran successfully.\n")
			} else {
				fmt.Printf("[OSV-local] index empty — will use online OSV API as fallback\n")
			}
		}
	})
	return osvIndex
}

func searchLocalOSV(eco, name, version string) []osvVuln {
	idx := getOSVIndex()
	normEco := strings.ToLower(strings.TrimSpace(eco))
	key := normEco + ":" + strings.ToLower(strings.TrimSpace(name))
	vulns := idx[key]
	if len(vulns) == 0 || version == "" {
		return vulns
	}
	normVer := version
	if normEco == "go" && len(normVer) > 2 && strings.ToLower(normVer[:2]) == "go" {
		normVer = normVer[2:]
	}
	var matched []osvVuln
	for _, v := range vulns {
		if osvAffectsVersion(v, normVer) {
			matched = append(matched, v)
		}
	}
	return matched
}

func osvAffectsVersion(v osvVuln, version string) bool {
	for _, aff := range v.Affected {
		for _, ver := range aff.Versions {
			if ver == version {
				return true
			}
		}
		for _, r := range aff.Ranges {
			var introduced, fixed string
			for _, e := range r.Events {
				if e.Introduced != "" {
					introduced = e.Introduced
				}
				if e.Fixed != "" {
					fixed = e.Fixed
				}
			}
			lowerOK := introduced == "" || introduced == "0" || !versionLess(version, introduced)
			upperOK := fixed == "" || versionLess(version, fixed)
			if lowerOK && upperOK {
				return true
			}
		}
	}
	return false
}

func versionLess(a, b string) bool {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		var na, nb int
		fmt.Sscanf(pa[i], "%d", &na)
		fmt.Sscanf(pb[i], "%d", &nb)
		if na != nb {
			return na < nb
		}
	}
	return len(pa) < len(pb)
}

func onlineOSVEnabled() bool {
	v := strings.TrimSpace(os.Getenv("WOLFEE_ONLINE_OSV_DEPS"))
	if v != "" {
		b, err := strconv.ParseBool(v)
		if err == nil {
			return b
		}
	}
	return externalDepsEnabled()
}

func parseSev(v osvVuln) string {
	db := strings.ToUpper(v.DatabaseSpecific.Severity)
	for _, s := range sevOrder {
		if db == s {
			return db
		}
	}
	for _, a := range v.Affected {
		db2 := strings.ToUpper(a.DatabaseSpecific.Severity)
		for _, s := range sevOrder {
			if db2 == s {
				return db2
			}
		}
	}
	for _, sev := range v.Severity {
		sc := cvssBaseScore(sev.Score)
		if sc > 0 {
			switch {
			case sc >= 9.0:
				return "CRITICAL"
			case sc >= 7.0:
				return "HIGH"
			case sc >= 4.0:
				return "MEDIUM"
			default:
				return "LOW"
			}
		}
	}
	return "UNKNOWN"
}

func cvssBaseScore(score string) float64 {
	var f float64
	if _, err := fmt.Sscanf(score, "%f", &f); err == nil && f > 0 {
		return f
	}
	if !strings.HasPrefix(score, "CVSS:") {
		return 0
	}
	s, _ := CalcCVSSv3(score)
	return s
}

func CalcCVSSv3(vec string) (float64, string) {
	if !strings.HasPrefix(vec, "CVSS:") {
		return 0, ""
	}
	m := map[string]string{}
	for _, p := range strings.Split(vec, "/") {
		kv := strings.SplitN(p, ":", 2)
		if len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	avTbl := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acTbl := map[string]float64{"L": 0.77, "H": 0.44}
	scope := m["S"]
	prTbl := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scope == "C" {
		prTbl = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	uiTbl := map[string]float64{"N": 0.85, "R": 0.62}
	impTbl := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}

	av, ok1 := avTbl[m["AV"]]
	ac, ok2 := acTbl[m["AC"]]
	pr, ok3 := prTbl[m["PR"]]
	ui, ok4 := uiTbl[m["UI"]]
	cImp, ok5 := impTbl[m["C"]]
	iImp, ok6 := impTbl[m["I"]]
	aImp, ok7 := impTbl[m["A"]]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return 0, ""
	}

	iss := 1 - ((1 - cImp) * (1 - iImp) * (1 - aImp))
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * av * ac * pr * ui

	var base float64
	if impact <= 0 {
		base = 0
	} else if scope == "U" {
		base = math.Min(impact+expl, 10)
	} else {
		base = math.Min(1.08*(impact+expl), 10)
	}
	base = math.Ceil(base*10) / 10

	var sev string
	switch {
	case base >= 9.0:
		sev = "CRITICAL"
	case base >= 7.0:
		sev = "HIGH"
	case base >= 4.0:
		sev = "MEDIUM"
	case base > 0:
		sev = "LOW"
	default:
		sev = "NONE"
	}
	return base, sev
}

func getFixed(v osvVuln) string {
	for _, a := range v.Affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return e.Fixed
				}
			}
		}
	}
	return ""
}

func firstCVE(id string, aliases []string) string {
	for _, a := range append([]string{id}, aliases...) {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return ""
}

func toVuln(v osvVuln) Vuln {
	r := make([]string, len(v.References))
	for i, ref := range v.References {
		r[i] = ref.URL
	}

	var cvssScore float64
	var cvssVector, cvssVersion string
	pickCVSS := func(typ string) bool {
		for _, sev := range v.Severity {
			if !strings.EqualFold(sev.Type, typ) {
				continue
			}
			sc, _ := CalcCVSSv3(sev.Score)
			if sc > 0 {
				cvssScore = sc
				cvssVector = sev.Score
				switch {
				case strings.HasPrefix(sev.Score, "CVSS:3.1"):
					cvssVersion = "3.1"
				case strings.HasPrefix(sev.Score, "CVSS:3.0"):
					cvssVersion = "3.0"
				case strings.HasPrefix(sev.Score, "CVSS:2"):
					cvssVersion = "2.0"
				}
				return true
			}
		}
		return false
	}
	if !pickCVSS("CVSS_V3") {
		pickCVSS("CVSS_V2")
	}

	return Vuln{
		ID:          v.ID,
		Summary:     v.Summary,
		Details:     v.Details,
		Published:   v.Published,
		Severity:    parseSev(v),
		Fix:         getFixed(v),
		Aliases:     v.Aliases,
		Refs:        r,
		CVE:         firstCVE(v.ID, v.Aliases),
		CVSSScore:   cvssScore,
		CVSSVector:  cvssVector,
		CVSSVersion: cvssVersion,
	}
}

func WarmOSVIndex() map[string][]osvVuln {
	return getOSVIndex()
}

func OSVIndexKeys() map[string]struct{} {
	idx := getOSVIndex()
	out := make(map[string]struct{}, len(idx))
	for k := range idx {
		out[k] = struct{}{}
	}
	return out
}

package localdata

import (
	"encoding/csv"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

var dataDir = func() string {
	if d := os.Getenv("WOLFEE_DATA_DIR"); d != "" {
		return d
	}
	return "/data"
}()

var (
	kevOnce sync.Once
	kevSet  map[string]struct{}
)

func KEVSet() map[string]struct{} {
	kevOnce.Do(func() {
		kevSet = make(map[string]struct{})
		b, err := os.ReadFile(filepath.Join(dataDir, "kev.json"))
		if err != nil {
			fmt.Printf("[localdata] KEV not found: %v\n", err)
			return
		}
		var d struct {
			Vulnerabilities []struct {
				CVEID string `json:"cveID"`
			} `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(b, &d); err != nil {
			fmt.Printf("[localdata] KEV parse error: %v\n", err)
			return
		}
		for _, v := range d.Vulnerabilities {
			kevSet[v.CVEID] = struct{}{}
		}
		fmt.Printf("[localdata] KEV loaded: %d entries\n", len(kevSet))
	})
	return kevSet
}

func InKEV(cveID string) bool {
	_, ok := KEVSet()[cveID]
	return ok
}

type EPSSEntry struct {
	Score      float64
	Percentile float64
}

var (
	epssOnce sync.Once
	epssMap  map[string]EPSSEntry
)

func EPSSMap() map[string]EPSSEntry {
	epssOnce.Do(func() {
		epssMap = make(map[string]EPSSEntry)
		f, err := os.Open(filepath.Join(dataDir, "epss.csv"))
		if err != nil {
			fmt.Printf("[localdata] EPSS not found: %v\n", err)
			return
		}
		defer f.Close()
		r := csv.NewReader(f)
		r.Comment = '#'
		records, err := r.ReadAll()
		if err != nil {
			fmt.Printf("[localdata] EPSS parse error: %v\n", err)
			return
		}
		for _, rec := range records {
			if len(rec) < 3 {
				continue
			}
			if !strings.HasPrefix(rec[0], "CVE-") {
				continue
			}
			score, _ := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
			pct, _ := strconv.ParseFloat(strings.TrimSpace(rec[2]), 64)
			epssMap[rec[0]] = EPSSEntry{Score: score, Percentile: pct}
		}
		fmt.Printf("[localdata] EPSS loaded: %d entries\n", len(epssMap))
	})
	return epssMap
}

func GetEPSS(cveID string) (EPSSEntry, bool) {
	e, ok := EPSSMap()[cveID]
	return e, ok
}

type ToxicEntry struct {
	Name        string `json:"name"`
	ProblemType string `json:"problem_type"`
	Description string `json:"description"`
	CommitLink  string `json:"commit_link"`
}

var (
	toxicOnce sync.Once
	toxicList []ToxicEntry
)

func ToxicList() []ToxicEntry {
	toxicOnce.Do(func() {
		b, err := os.ReadFile(filepath.Join(dataDir, "toxic.json"))
		if err != nil {
			fmt.Printf("[localdata] Toxic not found: %v\n", err)
			return
		}
		if err := json.Unmarshal(b, &toxicList); err != nil {
			fmt.Printf("[localdata] Toxic parse error: %v\n", err)
			return
		}
		fmt.Printf("[localdata] Toxic loaded: %d entries\n", len(toxicList))
	})
	return toxicList
}

var EcosystemDir = map[string]string{
	"npm":       "npm",
	"pypi":      "pypi",
	"maven":     "maven",
	"go":        "go",
	"golang":    "go",
	"cargo":     "cargo",
	"crates.io": "cargo",
	"nuget":     "nuget",
	"gem":       "rubygems",
	"rubygems":  "rubygems",
	"composer":  "packagist",
	"packagist": "packagist",
}

func NormalizeEco(eco string) string {
	return strings.ToLower(strings.TrimSpace(eco))
}

func OSVDir(ecosystem string) string {
	return filepath.Join(dataDir, "osv", ecosystem)
}

var (
	pocOnce  sync.Once
	pocIndex map[string]bool
)

func PoCIndex() map[string]bool {
	pocOnce.Do(func() {
		pocIndex = make(map[string]bool)
		pocDir := filepath.Join(dataDir, "poc")
		entries, err := os.ReadDir(pocDir)
		if err != nil {
			fmt.Printf("[localdata] PoC dir not found: %v\n", err)
			return
		}
		total := 0
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), "_index.txt") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(pocDir, e.Name()))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(strings.TrimSuffix(line, ".json"))
				if strings.HasPrefix(line, "CVE-") {
					pocIndex[line] = true
					total++
				}
			}
		}
		fmt.Printf("[localdata] PoC index loaded: %d CVEs\n", total)
	})
	return pocIndex
}

func HasPoC(cveID string) bool {
	return PoCIndex()[cveID]
}

type MalwareEntry struct {
	ID        string
	Ecosystem string
	Name      string
	Versions  []string
	Summary   string
	Reference string
	Aliases   []string
	Sources   []MalwareSourceRef
}

type MalwareSourceRef struct {
	Name     string
	ID       string
	URL      string
	Modified string
}

var (
	malwareOnce  sync.Once
	malwareIndex map[string][]MalwareEntry
)

func malwareCachePath() string {
	return filepath.Join(dataDir, "malware-index.gob")
}

func MalwareIndex() map[string][]MalwareEntry {
	malwareOnce.Do(func() {
		if idx, ok := loadMalwareCache(malwareCachePath()); ok {
			malwareIndex = idx
			fmt.Printf("[localdata] malware index ready (cache): %d package keys\n", len(malwareIndex))
			return
		}
		malwareIndex = buildMalwareIndex()
		fmt.Printf("[localdata] malware index ready: %d package keys\n", len(malwareIndex))
		if err := writeMalwareCache(malwareCachePath(), malwareIndex); err != nil {
			fmt.Printf("[localdata] malware cache write skipped: %v\n", err)
		}
	})
	return malwareIndex
}

func BuildAndWriteMalwareCache(path string) (int, error) {
	idx := buildMalwareIndex()
	if err := writeMalwareCache(path, idx); err != nil {
		return len(idx), err
	}
	return len(idx), nil
}

type malwareCacheEnvelope struct {
	Version int
	Index   map[string][]MalwareEntry
}

const malwareCacheVersion = 1

func loadMalwareCache(path string) (map[string][]MalwareEntry, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var env malwareCacheEnvelope
	if err := gob.NewDecoder(f).Decode(&env); err != nil {
		fmt.Printf("[localdata] malware cache decode failed: %v\n", err)
		return nil, false
	}
	if env.Version != malwareCacheVersion {
		fmt.Printf("[localdata] malware cache version mismatch: got %d want %d (rebuilding)\n",
			env.Version, malwareCacheVersion)
		return nil, false
	}
	return env.Index, true
}

func writeMalwareCache(path string, idx map[string][]MalwareEntry) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if err := gob.NewEncoder(f).Encode(malwareCacheEnvelope{
		Version: malwareCacheVersion,
		Index:   idx,
	}); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

type malOSVFile struct {
	ID         string   `json:"id"`
	Modified   string   `json:"modified"`
	Withdrawn  string   `json:"withdrawn"`
	Summary    string   `json:"summary"`
	Aliases    []string `json:"aliases"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Type string `json:"type"`
	} `json:"database_specific"`
}

func buildMalwareIndex() map[string][]MalwareEntry {
	idx := make(map[string][]MalwareEntry)
	type pos struct {
		key string
		i   int
	}
	dedupe := make(map[string]pos)

	addEntry := func(source, ecoFolder string, f malOSVFile) {
		if f.Withdrawn != "" {
			return
		}
		isMal := strings.HasPrefix(strings.ToUpper(f.ID), "MAL-") ||
			strings.EqualFold(f.DatabaseSpecific.Type, "malware") ||
			strings.EqualFold(f.DatabaseSpecific.Type, "malicious-package")
		if !isMal {
			return
		}
		ref := ""
		if len(f.References) > 0 {
			ref = f.References[0].URL
		}
		src := MalwareSourceRef{
			Name: source, ID: f.ID, URL: ref, Modified: f.Modified,
		}
		for _, aff := range f.Affected {
			name := strings.ToLower(strings.TrimSpace(aff.Package.Name))
			if name == "" {
				continue
			}
			eco := strings.ToLower(strings.TrimSpace(aff.Package.Ecosystem))
			if eco == "" {
				eco = strings.ToLower(ecoFolder)
			}
			key := eco + ":" + name
			dkey := key + ":" + strings.ToUpper(f.ID)
			if p, ok := dedupe[dkey]; ok {
				bucket := idx[p.key]
				bucket[p.i].Sources = append(bucket[p.i].Sources, src)
				continue
			}
			entry := MalwareEntry{
				ID:        f.ID,
				Ecosystem: eco,
				Name:      name,
				Versions:  aff.Versions,
				Summary:   f.Summary,
				Reference: ref,
				Aliases:   f.Aliases,
				Sources:   []MalwareSourceRef{src},
			}
			idx[key] = append(idx[key], entry)
			dedupe[dkey] = pos{key: key, i: len(idx[key]) - 1}
		}
	}

	parseFile := func(path, source, ecoFolder string) {
		b, err := os.ReadFile(path)
		if err != nil {
			return
		}
		var f malOSVFile
		if err := json.Unmarshal(b, &f); err != nil {
			return
		}
		addEntry(source, ecoFolder, f)
	}

	osvCount := 0
	seen := map[string]bool{}
	for _, dir := range EcosystemDir {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		root := OSVDir(dir)
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			if !strings.HasPrefix(strings.ToUpper(e.Name()), "MAL-") {
				continue
			}
			parseFile(filepath.Join(root, e.Name()), "osv", dir)
			osvCount++
		}
	}

	ossfRoot := filepath.Join(dataDir, "malware-ossf", "osv", "malicious")
	ossfCount := 0
	if _, err := os.Stat(ossfRoot); err == nil {
		filepath.WalkDir(ossfRoot, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".json") {
				return nil
			}
			rel, _ := filepath.Rel(ossfRoot, path)
			parts := strings.Split(rel, string(os.PathSeparator))
			ecoFolder := ""
			if len(parts) > 0 {
				ecoFolder = strings.ToLower(parts[0])
			}
			parseFile(path, "ossf", ecoFolder)
			ossfCount++
			return nil
		})
	}

	fmt.Printf("[localdata] malware sources: osv=%d files, ossf=%d files\n", osvCount, ossfCount)
	return idx
}

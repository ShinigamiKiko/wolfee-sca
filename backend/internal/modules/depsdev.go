package modules

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sca-go/internal/cache"
)

const depsDevBase = "https://api.deps.dev/v3alpha"

func externalDepsEnabled() bool {
	if v := strings.TrimSpace(os.Getenv("WOLFEE_DEPS_EXTERNAL")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	if v := strings.TrimSpace(os.Getenv("WOLFEE_ONLINE_OSV_DEPS")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return false
}

func onlineDepsEnabled() bool { return externalDepsEnabled() }

func ExternalDepsEnabled() bool { return externalDepsEnabled() }

var depGraphCache = cache.NewPersistent[[]Dependency](nil, "depsdev", 7*24*time.Hour)

func attachDepsDevPersistence(db any) { depGraphCache.AttachDB(db) }

func depGraphKey(system, pkg, version string) string {
	return system + ":" + pkg + "@" + version
}

// SupportedSystems maps a parsed purl system to its OSV ecosystem name. Every
// system parsePurl can produce belongs here — an entry missing from this map
// means QueryBatch asks OSV with an empty ecosystem and silently finds nothing.
var SupportedSystems = map[string]string{
	"NPM":       "npm",
	"GO":        "Go",
	"PYPI":      "PyPI",
	"CARGO":     "crates.io",
	"MAVEN":     "Maven",
	"NUGET":     "NuGet",
	"PACKAGIST": "Packagist",
	"RUBYGEMS":  "RubyGems",
	"SWIFT":     "SwiftURL",
}

type depsDevVersionKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type depsDevVersion struct {
	VersionKey depsDevVersionKey `json:"versionKey"`
	IsDefault  bool              `json:"isDefault"`
}

type depsDevPackage struct {
	Versions []depsDevVersion `json:"versions"`
}

type depsDevVersionDetail struct {
	Description string   `json:"description"`
	HomepageURL string   `json:"homepageUrl"`
	Licenses    []string `json:"licenses"`
	Links       []struct {
		Label string `json:"label"`
		URL   string `json:"url"`
	} `json:"links"`
	PublishedAt  string `json:"publishedAt"`
	IsDefault    bool   `json:"isDefault"`
	IsDeprecated bool   `json:"isDeprecated"`
}

type depsDevNode struct {
	VersionKey depsDevVersionKey `json:"versionKey"`
	Relation   string            `json:"relation"`
}

type depsDevEdge struct {
	FromNode int `json:"fromNode"`
	ToNode   int `json:"toNode"`
}

type depsDevGraph struct {
	Nodes []depsDevNode `json:"nodes"`
	Edges []depsDevEdge `json:"edges"`
}

func ResolveVersion(ctx context.Context, system, pkg, version string) (string, PackageInfo, error) {
	if !onlineDepsEnabled() {
		return strings.TrimSpace(version), PackageInfo{}, nil
	}

	ctx, cancel := withTimeout(ctx, 15*time.Second)
	defer cancel()

	sys := strings.ToLower(system)
	enc := url.PathEscape(pkg)

	resolvedVer := strings.TrimSpace(version)
	if resolvedVer == "" {
		var pkgData depsDevPackage
		if err := fetchJSON(ctx, fmt.Sprintf("%s/systems/%s/packages/%s", depsDevBase, sys, enc), &pkgData); err != nil {
			return "", PackageInfo{}, fmt.Errorf("deps.dev package lookup: %w", err)
		}
		for _, v := range pkgData.Versions {
			if v.IsDefault {
				resolvedVer = v.VersionKey.Version
				break
			}
		}
		if resolvedVer == "" && len(pkgData.Versions) > 0 {
			resolvedVer = pkgData.Versions[0].VersionKey.Version
		}
		if resolvedVer == "" {
			return "", PackageInfo{}, fmt.Errorf("cannot resolve version for %s", pkg)
		}
	}

	encVer := url.PathEscape(resolvedVer)
	var det depsDevVersionDetail
	if err := fetchJSON(ctx, fmt.Sprintf("%s/systems/%s/packages/%s/versions/%s", depsDevBase, sys, enc, encVer), &det); err != nil {
		// deps.dev only indexes npm, Go, Maven, PyPI, Cargo and NuGet, and it
		// knows nothing about private registries. When the SBOM already pinned
		// a version a miss here costs metadata, not the scan — failing would
		// drop the component before OSV ever sees it.
		if strings.TrimSpace(version) != "" {
			fmt.Printf("[deps.dev] no version detail for %s/%s@%s (%v) — using the SBOM version\n", sys, pkg, resolvedVer, err)
			return resolvedVer, PackageInfo{}, nil
		}
		return "", PackageInfo{}, fmt.Errorf("deps.dev version detail: %w", err)
	}

	links := make([]Link, len(det.Links))
	for i, l := range det.Links {
		links[i] = Link{URL: l.URL, Label: l.Label}
	}

	info := PackageInfo{
		Description:  det.Description,
		HomepageURL:  det.HomepageURL,
		Licenses:     det.Licenses,
		Links:        links,
		PublishedAt:  det.PublishedAt,
		IsDefault:    det.IsDefault,
		IsDeprecated: det.IsDeprecated,
	}
	return resolvedVer, info, nil
}

func FetchDependencies(ctx context.Context, system, pkg, version string) ([]Dependency, error) {
	if !onlineDepsEnabled() {
		return []Dependency{{Name: pkg, System: system, Version: version, Relation: "DIRECT"}}, nil
	}

	ckey := depGraphKey(system, pkg, version)
	if cached, ok := depGraphCache.Get(ckey); ok {
		return cached, nil
	}

	ctx, cancel := withTimeout(ctx, 45*time.Second)
	defer cancel()

	sys := strings.ToLower(system)
	enc := url.PathEscape(pkg)
	encVer := url.PathEscape(version)

	var graph depsDevGraph
	u := fmt.Sprintf("%s/systems/%s/packages/%s/versions/%s:dependencies", depsDevBase, sys, enc, encVer)
	if err := fetchJSON(ctx, u, &graph); err != nil {
		return []Dependency{{Name: pkg, System: system, Version: version, Relation: "DIRECT"}}, nil
	}

	seen := make(map[string]struct{})
	var deps []Dependency
	nodeIndex := make(map[int]int)

	if len(graph.Nodes) > 0 {
		root := graph.Nodes[0].VersionKey
		if root.Name != "" && root.Version != "" {
			key := root.System + ":" + root.Name + "@" + root.Version
			seen[key] = struct{}{}
			nodeIndex[0] = len(deps)
			deps = append(deps, Dependency{Name: root.Name, System: strings.ToUpper(root.System), Version: root.Version, Relation: "DIRECT"})
		}
	}
	for i, node := range graph.Nodes {
		if i == 0 {
			continue
		}
		vk := node.VersionKey
		if vk.Name == "" || vk.Version == "" {
			continue
		}
		key := vk.System + ":" + vk.Name + "@" + vk.Version
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		rel := node.Relation
		if rel == "" {
			rel = "INDIRECT"
		}
		sys := strings.ToUpper(vk.System)
		nodeIndex[i] = len(deps)
		deps = append(deps, Dependency{Name: vk.Name, System: sys, Version: vk.Version, Relation: rel})
	}

	parentSets := make(map[int]map[string]struct{}, len(deps))
	if len(graph.Edges) > 0 {
		workers := runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
		if workers > len(graph.Edges) {
			workers = len(graph.Edges)
		}
		chunk := (len(graph.Edges) + workers - 1) / workers

		localSets := make([]map[int]map[string]struct{}, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			start := w * chunk
			end := start + chunk
			if end > len(graph.Edges) {
				end = len(graph.Edges)
			}
			go func(worker, lo, hi int) {
				defer wg.Done()
				local := make(map[int]map[string]struct{})
				for i := lo; i < hi; i++ {
					edge := graph.Edges[i]
					toIdx, ok := nodeIndex[edge.ToNode]
					if !ok {
						continue
					}
					fromIdx, ok := nodeIndex[edge.FromNode]
					if !ok {
						continue
					}
					if local[toIdx] == nil {
						local[toIdx] = make(map[string]struct{})
					}
					parentPurl := BuildPURL(deps[fromIdx])
					local[toIdx][parentPurl] = struct{}{}
				}
				localSets[worker] = local
			}(w, start, end)
		}
		wg.Wait()

		for _, local := range localSets {
			for depIdx, names := range local {
				if parentSets[depIdx] == nil {
					parentSets[depIdx] = make(map[string]struct{})
				}
				for name := range names {
					parentSets[depIdx][name] = struct{}{}
				}
			}
		}
	}
	for i := range deps {
		for parent := range parentSets[i] {
			deps[i].Parents = append(deps[i].Parents, parent)
		}
		sort.Strings(deps[i].Parents)
	}

	depGraphCache.Set(ckey, deps)

	return deps, nil
}

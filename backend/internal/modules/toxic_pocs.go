package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sca-go/internal/modules/localdata"
)

const toxicURL = "https://raw.githubusercontent.com/toxic-repos/toxic-repos/main/data/json/toxic-repos.json"

type toxicEntry struct {
	Name        string `json:"name"`
	ProblemType string `json:"problem_type"`
	Description string `json:"description"`
	CommitLink  string `json:"commit_link"`
}

var (
	toxicMu   sync.RWMutex
	toxicList []toxicEntry
	toxicTS   time.Time
)

func loadToxic(ctx context.Context) []toxicEntry {
	if local := localdata.ToxicList(); len(local) > 0 {
		out := make([]toxicEntry, len(local))
		for i, e := range local {
			out[i] = toxicEntry{Name: e.Name, ProblemType: e.ProblemType,
				Description: e.Description, CommitLink: e.CommitLink}
		}
		return out
	}

	toxicMu.RLock()
	if toxicList != nil && time.Since(toxicTS) < time.Hour {
		l := toxicList
		toxicMu.RUnlock()
		return l
	}
	toxicMu.RUnlock()

	if !externalDepsEnabled() {
		return toxicList
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var list []toxicEntry
	if err := fetchJSON(ctx, toxicURL, &list); err != nil {
		toxicMu.RLock()
		l := toxicList
		toxicMu.RUnlock()
		return l
	}
	toxicMu.Lock()
	toxicList = list
	toxicTS = time.Now()
	toxicMu.Unlock()
	fmt.Printf("[TOXIC] loaded %d entries\n", len(list))
	return list
}

func CheckToxic(ctx context.Context, pkgName string) ToxicResult {
	list := loadToxic(ctx)
	needle := strings.ToLower(strings.TrimSpace(pkgName))
	for _, e := range list {
		n := strings.ToLower(e.Name)
		bare := needle
		if idx := strings.Index(needle, "/"); idx >= 0 {
			bare = needle[idx+1:]
		}
		if n == needle || strings.HasSuffix(n, "/"+needle) || n == bare {
			return ToxicResult{Found: true, ProblemType: e.ProblemType,
				Description: e.Description, CommitLink: e.CommitLink, Name: e.Name}
		}
	}
	return ToxicResult{Found: false}
}

const pocBase = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master"

type pocRaw struct {
	FullName        string `json:"full_name"`
	Name            string `json:"name"`
	HTMLURL         string `json:"html_url"`
	StargazersCount int    `json:"stargazers_count"`
}

func fetchOnePOC(ctx context.Context, cveID string) []PoCRepo {
	parts := strings.SplitN(cveID, "-", 3)
	if len(parts) < 2 {
		return []PoCRepo{}
	}
	year := parts[1]

	if idx := localdata.PoCIndex(); len(idx) > 0 && !idx[cveID] {
		return []PoCRepo{}
	}

	dataDir := os.Getenv("WOLFEE_DATA_DIR")
	if dataDir == "" {
		dataDir = "/data"
	}
	localPath := filepath.Join(dataDir, "poc", year, cveID+".json")
	if b, err := os.ReadFile(localPath); err == nil {
		var raw []pocRaw
		if json.Unmarshal(b, &raw) == nil && len(raw) > 0 {
			repos := make([]PoCRepo, 0, len(raw))
			for _, r := range raw {
				name := r.FullName
				if name == "" {
					name = r.Name
				}
				repos = append(repos, PoCRepo{Name: name, URL: r.HTMLURL, Stars: r.StargazersCount})
			}
			sort.Slice(repos, func(i, j int) bool { return repos[i].Stars > repos[j].Stars })
			if len(repos) > 5 {
				repos = repos[:5]
			}
			return repos
		}
	}

	url := fmt.Sprintf("%s/%s/%s.json", pocBase, year, cveID)

	if !externalDepsEnabled() {
		return []PoCRepo{}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return []PoCRepo{}
	}
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := httpClient.Do(req)
	if err != nil {
		return []PoCRepo{}
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return []PoCRepo{}
	}
	if resp.StatusCode != 200 {
		return []PoCRepo{}
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var raw []pocRaw
	if err := json.Unmarshal(body, &raw); err != nil {
		return []PoCRepo{}
	}

	repos := make([]PoCRepo, 0, len(raw))
	for _, r := range raw {
		name := r.FullName
		if name == "" {
			name = r.Name
		}
		repos = append(repos, PoCRepo{Name: name, URL: r.HTMLURL, Stars: r.StargazersCount})
	}
	sort.Slice(repos, func(i, j int) bool { return repos[i].Stars > repos[j].Stars })
	if len(repos) > 5 {
		repos = repos[:5]
	}
	return repos
}

func FetchPoCs(ctx context.Context, cveIDs []string) map[string][]PoCRepo {
	result := make(map[string][]PoCRepo, len(cveIDs))
	if len(cveIDs) == 0 {
		return result
	}

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	type item struct {
		id   string
		pocs []PoCRepo
	}

	jobs := make(chan string, len(cveIDs))
	out := make(chan item, len(cveIDs))

	workers := 10
	if len(cveIDs) < workers {
		workers = len(cveIDs)
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				out <- item{id: id, pocs: fetchOnePOC(ctx, id)}
			}
		}()
	}
	for _, id := range cveIDs {
		jobs <- id
	}
	close(jobs)
	go func() { wg.Wait(); close(out) }()

	for it := range out {
		result[it.id] = it.pocs
	}
	return result
}

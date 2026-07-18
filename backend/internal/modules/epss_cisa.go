package modules

import (
	"context"
	"fmt"
	"sync"
	"time"

	"sca-go/internal/modules/localdata"
)

func FetchEPSS(ctx context.Context, cveIDs []string) map[string]*EPSSScore {
	_ = ctx
	result := make(map[string]*EPSSScore, len(cveIDs))
	if len(cveIDs) == 0 {
		return result
	}
	local := localdata.EPSSMap()
	for _, id := range cveIDs {
		if e, ok := local[id]; ok {
			result[id] = &EPSSScore{EPSS: e.Score, Percentile: e.Percentile}
		}
	}
	return result
}

const cisaURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

var (
	cisaMu  sync.RWMutex
	cisaSet map[string]struct{}
	cisaTS  time.Time
)

func GetCisaKEV(ctx context.Context) (map[string]struct{}, error) {
	if local := localdata.KEVSet(); len(local) > 0 {
		return local, nil
	}
	if !externalDepsEnabled() {
		cisaMu.RLock()
		s := cisaSet
		cisaMu.RUnlock()
		if s == nil {
			s = make(map[string]struct{})
		}
		return s, nil
	}

	cisaMu.RLock()
	if cisaSet != nil && time.Since(cisaTS) < time.Hour {
		s := cisaSet
		cisaMu.RUnlock()
		return s, nil
	}
	cisaMu.RUnlock()

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var d struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := fetchJSON(ctx, cisaURL, &d); err != nil {
		cisaMu.RLock()
		s := cisaSet
		cisaMu.RUnlock()
		if s == nil {
			s = make(map[string]struct{})
		}
		return s, err
	}

	s := make(map[string]struct{}, len(d.Vulnerabilities))
	for _, v := range d.Vulnerabilities {
		s[v.CVEID] = struct{}{}
	}

	cisaMu.Lock()
	cisaSet = s
	cisaTS = time.Now()
	cisaMu.Unlock()

	fmt.Printf("[CISA] KEV loaded from API: %d entries\n", len(s))
	return s, nil
}

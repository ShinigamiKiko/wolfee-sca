package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/modules"
	"sca-go/internal/scanner"
)

type RulesGetter interface {
	GetRules(ctx context.Context) (domain.RulesConfig, error)
}

var scanHandlerState struct {
	mu    sync.RWMutex
	rules RulesGetter
	ready func() bool
}

func SetRulesGetter(rg RulesGetter) {
	scanHandlerState.mu.Lock()
	scanHandlerState.rules = rg
	scanHandlerState.mu.Unlock()
}

func SetReadyFunc(fn func() bool) {
	scanHandlerState.mu.Lock()
	scanHandlerState.ready = fn
	scanHandlerState.mu.Unlock()
}

func getRulesGetter() RulesGetter {
	scanHandlerState.mu.RLock()
	defer scanHandlerState.mu.RUnlock()
	return scanHandlerState.rules
}

func isWarm() bool {
	scanHandlerState.mu.RLock()
	fn := scanHandlerState.ready
	scanHandlerState.mu.RUnlock()
	return fn == nil || fn()
}

type cacheEntry struct {
	data *modules.ScanResult
	ts   time.Time
}

var (
	respCache   = make(map[string]*cacheEntry)
	respCacheMu sync.RWMutex
	cacheTTL    = 30 * time.Minute
)

func cacheKey(sys, pkg, ver string) string { return sys + ":" + pkg + ":" + ver }

func fromCache(key string) *modules.ScanResult {
	respCacheMu.RLock()
	e, ok := respCache[key]
	respCacheMu.RUnlock()
	if !ok || time.Since(e.ts) > cacheTTL {
		return nil
	}
	return e.data
}

func toCache(key string, data *modules.ScanResult) {
	respCacheMu.Lock()
	respCache[key] = &cacheEntry{data: data, ts: time.Now()}
	respCacheMu.Unlock()
}

type errorResponse struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

type scanRuleHit struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Action string `json:"action"`
}

type scanRulesMeta struct {
	ScanSkipped bool                  `json:"scanSkipped"`
	FinalAction string                `json:"finalAction"`
	Gate        string                `json:"gate"`
	Pipeline    string                `json:"pipeline"`
	Why         string                `json:"why,omitempty"`
	Reasons     []string              `json:"reasons,omitempty"`
	MatchedBy   string                `json:"matchedBy,omitempty"`
	MatchedRule *scanRuleHit          `json:"matchedRule,omitempty"`
	Decisions   []domain.GateDecision `json:"decisions,omitempty"`
}

type scanResponse struct {
	*modules.ScanResult
	Rules scanRulesMeta `json:"rules"`
}

type scanRequest struct {
	Name    string `json:"name"`
	System  string `json:"system"`
	Version string `json:"version"`
}

func ScanHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !isWarm() {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable,
			"vulnerability indexes are still loading, retry in a few seconds")
		return
	}

	var req scanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.System = strings.ToUpper(strings.TrimSpace(req.System))
	req.Version = strings.TrimSpace(req.Version)

	if req.Name == "" {
		writeError(w, http.StatusBadRequest, `"name" is required`)
		return
	}
	if _, ok := modules.SupportedSystems[req.System]; !ok {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf(`unknown system %q — supported: NPM, GO, PYPI, CARGO, MAVEN, NUGET`, req.System))
		return
	}

	var cfg domain.RulesConfig
	if rg := getRulesGetter(); rg != nil {
		var err error
		cfg, err = rg.GetRules(r.Context())
		if err != nil {
			cfg = domain.DefaultRulesConfig()
		}
	} else {
		cfg = domain.DefaultRulesConfig()
	}

	resp, cacheStatus, err := scanWithServiceRules(r.Context(), req.Name, req.System, req.Version, cfg)
	if err != nil {
		writeError(w, cacheStatus, err.Error())
		return
	}
	if cacheStatus == httpCacheHit {
		w.Header().Set("X-Cache", "HIT")
	} else if cacheStatus == httpCacheMiss {
		w.Header().Set("X-Cache", "MISS")
	}
	writeJSON(w, http.StatusOK, resp)
}

const (
	httpCacheNone = iota
	httpCacheHit
	httpCacheMiss
)

func scanWithServiceRules(
	ctx context.Context,
	name, system, version string,
	cfg domain.RulesConfig,
) (*scanResponse, int, error) {
	preMeta := evaluatePreScanFromDomain(name, cfg)
	if preMeta.ScanSkipped {
		return &scanResponse{
			ScanResult: &modules.ScanResult{
				Package:          name,
				System:           system,
				RequestedVersion: version,
				ResolvedVersion:  version,
				ScannedAt:        time.Now().UTC().Format(time.RFC3339),
			},
			Rules: toScanRulesMeta(resolveGateFromDomain(preMeta)),
		}, httpCacheNone, nil
	}

	key := cacheKey(system, name, version)
	if hit := fromCache(key); hit != nil {
		meta := toScanRulesMeta(resolveGateFromDomain(applyPostScanFromDomain(hit, cfg, preMeta)))
		return &scanResponse{ScanResult: hit, Rules: meta}, httpCacheHit, nil
	}

	result, err := scanner.Scan(ctx, system, name, version)
	if err != nil {
		status := 502
		if strings.Contains(err.Error(), "cannot resolve version") {
			status = 404
		}
		return nil, status, err
	}

	toCache(key, result)

	meta := toScanRulesMeta(resolveGateFromDomain(applyPostScanFromDomain(result, cfg, preMeta)))
	return &scanResponse{ScanResult: result, Rules: meta}, httpCacheMiss, nil
}

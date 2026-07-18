package api

import (
	"fmt"
	"strings"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/modules"
)

func toScanRulesMeta(g domain.GateResult) scanRulesMeta {
	m := scanRulesMeta{
		ScanSkipped: g.ScanSkipped,
		FinalAction: g.FinalAction,
		Gate:        g.Gate,
		Pipeline:    g.Pipeline,
		Why:         g.Why,
		Reasons:     g.Reasons,
		MatchedBy:   g.MatchedBy,
		Decisions:   g.Decisions,
	}
	return m
}

func evaluatePreScanFromDomain(pkgName string, cfg domain.RulesConfig) domain.GateResult {
	meta := domain.GateResult{FinalAction: "allow", Decisions: []domain.GateDecision{}}
	for _, ig := range cfg.Ignores {
		if !strings.EqualFold(strings.TrimSpace(ig.ID), strings.TrimSpace(pkgName)) {
			continue
		}
		if isDomainIgnoreExpired(ig) {
			continue
		}
		act := strings.ToLower(strings.TrimSpace(ig.Action))
		if act == "" {
			act = "ignore"
		}
		meta.FinalAction = act
		meta.MatchedBy = "ignore"
		meta.Reasons = append(meta.Reasons, fmt.Sprintf("ignore rule matched for package %q", pkgName))
		meta.Decisions = append(meta.Decisions, domain.GateDecision{
			Source: "ignore", RuleID: ig.ID, Name: "Ignore entry",
			Matched: true, Action: act,
			Message: fmt.Sprintf("package %q matched ignore entry", pkgName),
		})
		if act == "ignore" || act == "block" {
			meta.ScanSkipped = true
		}
		return meta
	}
	return meta
}

func applyPostScanFromDomain(result *modules.ScanResult, cfg domain.RulesConfig, base domain.GateResult) domain.GateResult {
	meta := base
	if result == nil {
		return meta
	}

	policyMatched := false
	for _, p := range cfg.Policies {
		if !p.Enabled || len(p.Conds) == 0 {
			continue
		}
		if policyMatchesScanResult(result, p) {
			act := strings.ToLower(strings.TrimSpace(p.Action))
			if act == "" {
				act = "warn"
			}
			meta.Decisions = append(meta.Decisions, domain.GateDecision{
				Source: "policy", RuleID: p.ID, Name: p.Name,
				Matched: true, Action: act, Message: "policy conditions matched",
			})
			if !policyMatched {
				meta.MatchedBy = "policy"
				meta.Reasons = append(meta.Reasons, fmt.Sprintf("policy %q matched", p.Name))
				meta.FinalAction = maxDomainAction(meta.FinalAction, act)
				policyMatched = true
			}
		}
	}

	thrDec, thrReasons, thrAction := evalThresholdsFromScanResult(result, cfg.Thresholds)
	meta.Decisions = append(meta.Decisions, thrDec...)
	if thrAction != "allow" {
		meta.MatchedBy = "threshold"
		meta.Reasons = append(meta.Reasons, thrReasons...)
		meta.FinalAction = maxDomainAction(meta.FinalAction, thrAction)
	}
	return meta
}

func resolveGateFromDomain(meta domain.GateResult) domain.GateResult {
	if strings.EqualFold(meta.FinalAction, "block") {
		meta.Gate = "block"
		meta.Pipeline = "failed"
		if len(meta.Reasons) > 0 {
			meta.Why = strings.Join(meta.Reasons, "; ")
		} else {
			meta.Why = "blocked by policy"
		}
	} else {
		meta.Gate = "pass"
		meta.Pipeline = "passed"
		if strings.EqualFold(meta.FinalAction, "ignore") {
			meta.Why = "ignored by configured rule"
		}
	}
	return meta
}

func policyMatchesScanResult(r *modules.ScanResult, p domain.PolicyRule) bool {
	for _, c := range p.Conds {
		if !condMatchesScanResult(r, c) {
			return false
		}
	}
	return true
}

func condMatchesScanResult(r *modules.ScanResult, c domain.RuleCondition) bool {
	key := strings.ToLower(strings.TrimSpace(c.Key))
	op := strings.TrimSpace(c.Op)
	val := strings.TrimSpace(c.Val)

	switch key {
	case "package":
		return strCmp(r.Package, op, val)
	case "toxic":
		found := r.Toxic.Found
		if !found {
			for _, d := range r.Deps {
				if d.Toxic.Found {
					found = true
					break
				}
			}
		}
		return boolCmp(found, op, val)
	case "malware":
		found := r.Malware.Found
		if !found {
			for _, d := range r.Deps {
				if d.Malware.Found {
					found = true
					break
				}
			}
		}
		return boolCmp(found, op, val)
	case "vulns":
		total := 0
		for _, d := range r.Deps {
			total += d.VulnCount
		}
		return numCmp(float64(total), op, val)
	case "deprecated":
		return boolCmp(r.Info.IsDeprecated, op, val)
	}

	for _, d := range r.Deps {
		for _, v := range d.Vulns {
			switch key {
			case "severity":
				if strCmp(strings.ToUpper(v.Severity), op, strings.ToUpper(val)) {
					return true
				}
			case "cve":
				if strCmp(strings.ToUpper(v.CVE), op, strings.ToUpper(val)) ||
					strCmp(strings.ToUpper(v.ID), op, strings.ToUpper(val)) {
					return true
				}
			case "kev":
				if boolCmp(v.InKEV, op, val) {
					return true
				}
			case "poc":
				if boolCmp(len(v.PoCs) > 0, op, val) {
					return true
				}
			case "epss":
				ep := 0.0
				if v.EPSS != nil {
					ep = v.EPSS.EPSS
				}
				if numCmp(ep, op, val) {
					return true
				}
			case "cvss3":
				score := 0.0
				if v.CVSS != nil && v.CVSS.CVSS3 != nil {
					score = v.CVSS.CVSS3.Score
				}
				if numCmp(score, op, val) {
					return true
				}
			}
		}
	}
	return false
}

func evalThresholdsFromScanResult(r *modules.ScanResult, t domain.Thresholds) ([]domain.GateDecision, []string, string) {
	var decisions []domain.GateDecision
	var reasons []string
	final := "allow"

	hasKEV, hasPoC := false, false
	hasToxic := r.Toxic.Found
	hasMalware := r.Malware.Found
	thr := float64(t.Epss) / 10.0
	highEPSS := false

	for _, d := range r.Deps {
		if d.Toxic.Found {
			hasToxic = true
		}
		if d.Malware.Found {
			hasMalware = true
		}
		for _, v := range d.Vulns {
			if v.InKEV {
				hasKEV = true
			}
			if len(v.PoCs) > 0 {
				hasPoC = true
			}
			if v.EPSS != nil && v.EPSS.EPSS >= thr {
				highEPSS = true
			}
		}
	}

	type check struct {
		cond                      bool
		id, name, action, message string
	}
	checks := []check{
		{r.Summary.CRITICAL > t.Crit, "critical", "Critical threshold", "block",
			fmt.Sprintf("critical threshold exceeded: %d > %d", r.Summary.CRITICAL, t.Crit)},
		{r.Summary.HIGH > t.High, "high", "High threshold", "block",
			fmt.Sprintf("high threshold exceeded: %d > %d", r.Summary.HIGH, t.High)},
		{r.Summary.MEDIUM > t.Med, "medium", "Medium threshold", "warn",
			fmt.Sprintf("medium threshold exceeded: %d > %d", r.Summary.MEDIUM, t.Med)},
		{t.Kev && hasKEV, "kev", "KEV presence", "block", "KEV vulnerability detected"},
		{t.Toxic && hasToxic, "toxic", "Toxic package", "block", "toxic package detected"},
		{t.Malware && hasMalware, "malware", "Malicious package", "block", "malicious package detected"},
		{t.Poc && hasPoC, "poc", "Public PoC", "block", "public PoC detected"},
		{highEPSS, "epss", "EPSS threshold", "warn",
			fmt.Sprintf("EPSS threshold reached: >= %.1f", thr)},
	}

	for _, ch := range checks {
		if ch.cond {
			reasons = append(reasons, ch.message)
			decisions = append(decisions, domain.GateDecision{
				Source: "threshold", RuleID: ch.id, Name: ch.name,
				Matched: true, Action: ch.action, Message: ch.message,
			})
			final = maxDomainAction(final, ch.action)
		}
	}
	return decisions, reasons, final
}

func maxDomainAction(a, b string) string {
	rank := map[string]int{"allow": 0, "ignore": 1, "warn": 2, "block": 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func isDomainIgnoreExpired(ig domain.IgnoreEntry) bool {
	if ig.Expired {
		return true
	}
	if ig.Expires == nil || *ig.Expires == "" {
		return false
	}
	t, err := time.Parse("2006-01-02", *ig.Expires)
	if err != nil {
		return false
	}
	return time.Now().After(t.Add(24 * time.Hour))
}

func strCmp(left, op, right string) bool {
	switch op {
	case "=", "==":
		return strings.EqualFold(left, right)
	case "!=":
		return !strings.EqualFold(left, right)
	}
	return false
}

func boolCmp(left bool, op, raw string) bool {
	right := strings.EqualFold(raw, "true") || raw == "1"
	switch op {
	case "=", "==":
		return left == right
	case "!=":
		return left != right
	}
	return false
}

func numCmp(left float64, op, raw string) bool {
	var right float64
	if _, err := fmt.Sscanf(raw, "%f", &right); err != nil {
		return false
	}
	switch op {
	case "=", "==":
		return left == right
	case "!=":
		return left != right
	case ">":
		return left > right
	case ">=":
		return left >= right
	case "<":
		return left < right
	case "<=":
		return left <= right
	}
	return false
}

package service

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"sca-go/internal/domain"
)

type RulesEngineAdapter struct{}

func NewRulesEngineAdapter() *RulesEngineAdapter { return &RulesEngineAdapter{} }

func (e *RulesEngineAdapter) EvaluatePreScan(pkgName string, cfg domain.RulesConfig) domain.GateResult {
	result := domain.GateResult{FinalAction: "allow", Decisions: []domain.GateDecision{}}

	for _, ig := range cfg.Ignores {
		// An entry carrying a vulnerability ID is a triage decision about one
		// finding, not a request to stop scanning the package. Skipping the
		// whole package here would drop its other vulnerabilities and report
		// them as "fixed in current BOM"; EvaluatePostScan suppresses these
		// entries per finding instead.
		if strings.TrimSpace(ig.VulnID) != "" {
			continue
		}
		target := strings.TrimSpace(ig.Sub)
		if target == "" {
			target = strings.TrimSpace(ig.ID)
		}
		if !strings.EqualFold(target, strings.TrimSpace(pkgName)) {
			continue
		}
		if ignoreExpired(ig) {
			continue
		}
		act := strings.ToLower(strings.TrimSpace(ig.Action))
		if act == "" {
			act = "ignore"
		}
		result.FinalAction = act
		result.Reasons = append(result.Reasons, fmt.Sprintf("ignore rule matched for package %q", pkgName))
		result.Decisions = append(result.Decisions, domain.GateDecision{
			Source:  "ignore",
			RuleID:  ig.ID,
			Name:    "Ignore entry",
			Matched: true,
			Action:  act,
			Message: fmt.Sprintf("package %q matched ignore entry", pkgName),
		})
		if act == "block" || act == "ignore" {
			result.ScanSkipped = true
		}
		return result
	}
	return result
}

func (e *RulesEngineAdapter) EvaluatePostScan(
	vulns []domain.Vulnerability,
	toxic bool,
	malware bool,
	cfg domain.RulesConfig,
	base domain.GateResult,
) domain.GateResult {
	meta := base

	if strings.EqualFold(meta.FinalAction, "ignore") {
		meta.Gate = "pass"
		meta.Pipeline = "passed"
		meta.Why = "ignored by configured rule"
		return meta
	}

	policyMatched := false
	for _, p := range cfg.Policies {
		if !p.Enabled || len(p.Conds) == 0 {
			continue
		}
		if policyMatchesDomain(vulns, toxic, malware, p) {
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
				meta.FinalAction = maxActionStr(meta.FinalAction, act)
				policyMatched = true
			}
		}
	}

	thrDecisions, thrReasons, thrAction := evalThresholds(vulns, toxic, malware, cfg.Thresholds)
	meta.Decisions = append(meta.Decisions, thrDecisions...)
	if thrAction != "allow" {
		meta.MatchedBy = "threshold"
		meta.Reasons = append(meta.Reasons, thrReasons...)
		meta.FinalAction = maxActionStr(meta.FinalAction, thrAction)
	}

	return resolveGate(meta)
}

func policyMatchesDomain(vulns []domain.Vulnerability, toxic, malware bool, p domain.PolicyRule) bool {
	for _, c := range p.Conds {
		if !condMatchesDomain(vulns, toxic, malware, c) {
			return false
		}
	}
	return true
}

func condMatchesDomain(vulns []domain.Vulnerability, toxic, malware bool, c domain.RuleCondition) bool {
	key := strings.ToLower(strings.TrimSpace(c.Key))
	op := strings.TrimSpace(c.Op)
	val := strings.TrimSpace(c.Val)

	switch key {
	case "toxic":
		return compareBool(toxic, op, val)
	case "malware":
		return compareBool(malware, op, val)
	case "vulns":
		return compareNum(float64(len(vulns)), op, val)
	}

	for _, v := range vulns {
		switch key {
		case "severity":
			if compareStr(strings.ToUpper(v.Severity), op, strings.ToUpper(val)) {
				return true
			}
		case "cve":
			if compareStr(strings.ToUpper(v.CVE), op, strings.ToUpper(val)) ||
				compareStr(strings.ToUpper(v.ID), op, strings.ToUpper(val)) {
				return true
			}
		case "kev":
			if compareBool(v.InKEV, op, val) {
				return true
			}
		case "poc":
			if compareBool(v.HasPoC, op, val) {
				return true
			}
		case "epss":
			if compareNum(v.EPSS, op, val) {
				return true
			}
		case "cvss3":
			if compareNum(v.CVSS3, op, val) {
				return true
			}
		}
	}
	return false
}

func evalThresholds(vulns []domain.Vulnerability, toxic, malware bool, t domain.Thresholds) ([]domain.GateDecision, []string, string) {
	var decisions []domain.GateDecision
	var reasons []string
	final := "allow"

	counts := map[string]int{}
	hasKEV, hasPoC, highEPSS := false, false, false
	thr := float64(t.Epss) / 10.0

	for _, v := range vulns {
		counts[strings.ToUpper(v.Severity)]++
		if v.InKEV {
			hasKEV = true
		}
		if v.HasPoC {
			hasPoC = true
		}
		if v.EPSS >= thr {
			highEPSS = true
		}
	}

	checks := []struct {
		cond    bool
		ruleID  string
		name    string
		action  string
		message string
	}{
		{counts["CRITICAL"] > t.Crit, "critical", "Critical threshold", "block",
			fmt.Sprintf("critical threshold exceeded: %d > %d", counts["CRITICAL"], t.Crit)},
		{counts["HIGH"] > t.High, "high", "High threshold", "block",
			fmt.Sprintf("high threshold exceeded: %d > %d", counts["HIGH"], t.High)},
		{counts["MEDIUM"] > t.Med, "medium", "Medium threshold", "warn",
			fmt.Sprintf("medium threshold exceeded: %d > %d", counts["MEDIUM"], t.Med)},
		{t.Kev && hasKEV, "kev", "KEV presence", "block", "KEV vulnerability detected"},
		{t.Toxic && toxic, "toxic", "Toxic package", "block", "toxic package detected"},
		{t.Malware && malware, "malware", "Malicious package", "block", "malicious package detected"},
		{t.Poc && hasPoC, "poc", "Public PoC", "block", "public PoC detected"},
		{highEPSS, "epss", "EPSS threshold", "warn",
			fmt.Sprintf("EPSS threshold reached: >= %.1f", thr)},
	}

	for _, ch := range checks {
		if ch.cond {
			reasons = append(reasons, ch.message)
			decisions = append(decisions, domain.GateDecision{
				Source: "threshold", RuleID: ch.ruleID, Name: ch.name,
				Matched: true, Action: ch.action, Message: ch.message,
			})
			final = maxActionStr(final, ch.action)
		}
	}
	return decisions, reasons, final
}

func resolveGate(meta domain.GateResult) domain.GateResult {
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

func maxActionStr(a, b string) string {
	rank := map[string]int{"allow": 0, "ignore": 1, "warn": 2, "block": 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func ignoreExpired(ig domain.IgnoreEntry) bool {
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

func compareStr(left, op, right string) bool {
	switch op {
	case "=", "==":
		return strings.EqualFold(left, right)
	case "!=":
		return !strings.EqualFold(left, right)
	}
	return false
}

func compareBool(left bool, op, raw string) bool {
	right := strings.EqualFold(raw, "true") || raw == "1"
	switch op {
	case "=", "==":
		return left == right
	case "!=":
		return left != right
	}
	return false
}

func compareNum(left float64, op, raw string) bool {
	right, err := strconv.ParseFloat(raw, 64)
	if err != nil {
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

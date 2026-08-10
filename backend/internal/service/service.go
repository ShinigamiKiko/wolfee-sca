package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
	"sca-go/internal/notify"
	"sca-go/internal/repository"
)

type ScanNotifier interface {
	SendScanReport(ctx context.Context, r notify.ScanReport) error
}

const (
	JobPending    = domain.JobPending
	JobProcessing = domain.JobProcessing
	JobDone       = domain.JobDone
	JobFailed     = domain.JobFailed
)

type Scanner interface {
	Scan(ctx context.Context, system, name, version string) (ScanResult, error)
}

type ScanResult struct {
	Vulnerabilities []domain.Vulnerability
	Toxic           bool
	ToxicType       string
	ToxicDesc       string
	ToxicCommit     string
	Malware         bool
	MalwareID       string
	MalwareRef      string
	MalwareSummary  string
	MalwareSources  []string
	MalwareMismatch string
	IsDeprecated    bool
	Licenses        []string
	ResolvedVersion string
	Deps            []ScannedDepInfo
}

type ScannedDepInfo struct {
	Name     string
	Version  string
	Purl     string
	Relation string
	Parents  []string
}

type RulesEngine interface {
	EvaluatePreScan(pkgName string, cfg domain.RulesConfig) domain.GateResult
	EvaluatePostScan(vulns []domain.Vulnerability, toxic, malware bool, cfg domain.RulesConfig, base domain.GateResult) domain.GateResult
}

type Stores struct {
	Projects      repository.ProjectRepository
	Branches      repository.ProjectBranchRepository
	BOMs          repository.BOMRepository
	Components    repository.ComponentRepository
	Edges         repository.ComponentEdgeRepository
	Findings      repository.FindingRepository
	AnalysisAudit repository.AnalysisAuditRepository
	Jobs          repository.JobRepository
	Rules         repository.RulesRepository
	ImageScans    repository.ImageScanRepository
	PortfolioGate repository.PortfolioGateRepository

	Users   repository.UserRepository
	Teams   repository.TeamRepository
	APIKeys repository.APIKeyRepository
	ACL     repository.ACLRepository
	Secrets repository.SecretsRepository
}

type Service struct {
	stores  Stores
	scanner Scanner
	rules   RulesEngine

	tokens       *auth.TokenIssuer
	ldap         auth.LDAPAuthenticator
	legacyAPIKey string

	notifier ScanNotifier

	bomRetention int

	bgCtx context.Context
	bgWG  sync.WaitGroup
}

func New(stores Stores, scanner Scanner, rules RulesEngine) *Service {
	return &Service{stores: stores, scanner: scanner, rules: rules, bgCtx: context.Background()}
}

func (s *Service) SetAuth(tokens *auth.TokenIssuer, ldap auth.LDAPAuthenticator, legacyAPIKey string) {
	s.tokens = tokens
	s.ldap = ldap
	s.legacyAPIKey = legacyAPIKey
}

func (s *Service) SetBOMRetention(keep int) {
	if keep >= 1 {
		s.bomRetention = keep
	}
}

func (s *Service) bomRetentionCount() int {
	if s.bomRetention >= 1 {
		return s.bomRetention
	}
	return defaultBOMRetention
}

func (s *Service) SetNotifier(n ScanNotifier) { s.notifier = n }

func (s *Service) notifyScanComplete(job *domain.Job, findings []domain.Finding, summary domain.ImportSummary) {
	if s.notifier == nil || job == nil {
		return
	}
	gate := "pass"
	for _, f := range findings {
		if f.Gate == "block" {
			gate = "block"
			break
		}
	}
	name := job.ProjectUUID
	if p, err := s.stores.Projects.GetByID(s.backgroundContext(), job.ProjectUUID); err == nil && p != nil && p.Name != "" {
		name = p.Name
	}

	rank := func(sev string) int {
		switch strings.ToUpper(sev) {
		case "CRITICAL":
			return 0
		case "HIGH":
			return 1
		case "MEDIUM":
			return 2
		case "LOW":
			return 3
		default:
			return 4
		}
	}
	var rf []notify.ReportFinding
	for _, f := range findings {
		if f.Suppressed || f.Delta == domain.DeltaFixed {
			continue
		}
		rf = append(rf, notify.ReportFinding{
			ID:           f.Vulnerability.ID,
			Severity:     strings.ToUpper(f.Vulnerability.Severity),
			Component:    f.ComponentName,
			Version:      f.ComponentVersion,
			FixedVersion: f.Vulnerability.FixedVersion,
			New:          f.Delta == domain.DeltaNew,
			KEV:          f.Vulnerability.InKEV,
		})
	}
	sort.SliceStable(rf, func(i, j int) bool {
		if ri, rj := rank(rf[i].Severity), rank(rf[j].Severity); ri != rj {
			return ri < rj
		}
		return rf[i].New && !rf[j].New
	})
	total := len(rf)
	const maxList = 10
	if len(rf) > maxList {
		rf = rf[:maxList]
	}

	report := notify.ScanReport{
		ProjectName:   name,
		ProjectUUID:   job.ProjectUUID,
		Gate:          gate,
		Summary:       summary,
		Findings:      rf,
		TotalFindings: total,
	}
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		ctx, cancel := context.WithTimeout(s.backgroundContext(), 15*time.Second)
		defer cancel()
		if err := s.notifier.SendScanReport(ctx, report); err != nil {
			fmt.Printf("[notify] scan report failed project=%s: %v\n", job.ProjectUUID, err)
		}
	}()
}

func (s *Service) SetBackgroundContext(ctx context.Context) {
	if ctx != nil {
		s.bgCtx = ctx
	}
}

func (s *Service) backgroundContext() context.Context {
	if s.bgCtx == nil {
		return context.Background()
	}
	return s.bgCtx
}

func (s *Service) DrainBackground(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		fmt.Printf("[service] background tasks did not drain within %s\n", timeout)
		return false
	}
}

func (s *Service) Ping(ctx context.Context) error {
	_, err := s.stores.Projects.List(ctx)
	return err
}

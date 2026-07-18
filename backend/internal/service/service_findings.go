package service

import (
	"context"
	"sort"
	"strings"
	"time"

	"sca-go/internal/domain"
)

func (s *Service) GetFindings(ctx context.Context, projectUUID string) ([]domain.Finding, error) {
	return s.GetFindingsForBranch(ctx, projectUUID, "")
}

func (s *Service) GetFindingsForBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.Finding, error) {
	ok, err := s.stores.Projects.Exists(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound("project not found")
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	findings, err := s.stores.Findings.ListByProject(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	active, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return []domain.Finding{}, nil
	}
	filtered := findings[:0]
	for _, f := range findings {
		if f.BOMUUID == active.UUID {
			filtered = append(filtered, f)
		}
	}
	return filtered, nil
}

func qualityGateCVSS(v domain.Vulnerability) (float64, string, string) {
	if v.CVSS4 > 0 {
		return v.CVSS4, "4.0", v.CVSS4Vector
	}
	if v.CVSS3 > 0 {
		return v.CVSS3, "3.x", v.CVSS3Vector
	}
	if v.CVSS2 > 0 {
		return v.CVSS2, "2.0", v.CVSS2Vector
	}
	return 0, "", ""
}

func qualityGateSeverityRank(severity string) int {
	switch strings.ToUpper(severity) {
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

func (s *Service) GetBranchQualityGate(ctx context.Context, projectUUID, branchRef string) (domain.BranchQualityGate, error) {
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return domain.BranchQualityGate{}, err
	}
	bom, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return domain.BranchQualityGate{}, ErrNotFound("no active BOM for this branch")
	}
	findings, err := s.stores.Findings.ListByBOM(ctx, bom.UUID)
	if err != nil {
		return domain.BranchQualityGate{}, err
	}

	result := domain.BranchQualityGate{
		ProjectUUID:   projectUUID,
		Branch:        branch,
		BOMUUID:       bom.UUID,
		BOMStatus:     bom.Status,
		Gate:          "pass",
		Pipeline:      "passed",
		FindingsTotal: len(findings),
		EvaluatedAt:   bom.UploadedAt,
		Blockers:      []domain.BranchQualityGateBlocker{},
		Findings:      []domain.BranchQualityGateFinding{},
	}
	if bom.Summary != nil && !bom.Summary.ProcessedAt.IsZero() {
		result.EvaluatedAt = bom.Summary.ProcessedAt
	}
	for _, finding := range findings {
		switch strings.ToUpper(finding.Vulnerability.Severity) {
		case "CRITICAL":
			result.Critical++
		case "HIGH":
			result.High++
		case "MEDIUM":
			result.Medium++
		case "LOW":
			result.Low++
		default:
			result.Unassigned++
		}
		cvss, cvssVersion, cvssVector := qualityGateCVSS(finding.Vulnerability)
		result.Findings = append(result.Findings, domain.BranchQualityGateFinding{
			FindingUUID:      finding.UUID,
			BranchUUID:       branch.UUID,
			BranchName:       branch.Name,
			VulnerabilityID:  finding.Vulnerability.ID,
			CVE:              finding.Vulnerability.CVE,
			GHSA:             finding.Vulnerability.GHSA,
			Title:            finding.Vulnerability.Summary,
			ComponentName:    finding.ComponentName,
			ComponentVersion: finding.ComponentVersion,
			Severity:         strings.ToUpper(finding.Vulnerability.Severity),
			CVSS:             cvss,
			CVSSVersion:      cvssVersion,
			CVSSVector:       cvssVector,
			Gate:             finding.Gate,
			PolicyAction:     finding.PolicyAction,
			PolicyWhy:        finding.PolicyWhy,
			Delta:            finding.Delta,
		})
		if !strings.EqualFold(finding.Gate, "block") {
			continue
		}
		result.Gate = "block"
		result.Pipeline = "failed"
		result.BlockingFindings++
		result.Blockers = append(result.Blockers, domain.BranchQualityGateBlocker{
			FindingUUID:      finding.UUID,
			VulnerabilityID:  finding.Vulnerability.ID,
			ComponentName:    finding.ComponentName,
			ComponentVersion: finding.ComponentVersion,
			Severity:         finding.Vulnerability.Severity,
			PolicyWhy:        finding.PolicyWhy,
		})
	}
	sort.SliceStable(result.Findings, func(i, j int) bool {
		left, right := result.Findings[i], result.Findings[j]
		leftRank, rightRank := qualityGateSeverityRank(left.Severity), qualityGateSeverityRank(right.Severity)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		if left.CVSS != right.CVSS {
			return left.CVSS > right.CVSS
		}
		return left.VulnerabilityID < right.VulnerabilityID
	})
	return result, nil
}

func (s *Service) GetFindingsByBOM(ctx context.Context, bomUUID string) ([]domain.Finding, error) {
	bom, err := s.stores.BOMs.GetByID(ctx, bomUUID)
	if err != nil {
		return nil, ErrNotFound("bom not found")
	}
	if err := s.checkProjectAccess(ctx, bom.ProjectUUID); err != nil {
		return nil, err
	}
	findings, err := s.stores.Findings.ListByBOM(ctx, bom.UUID)
	if err != nil {
		return nil, err
	}
	if findings == nil {
		return []domain.Finding{}, nil
	}
	return findings, nil
}

func (s *Service) GetFindingByUUID(ctx context.Context, findingUUID string) (domain.Finding, error) {
	f, err := s.stores.Findings.GetByUUID(ctx, findingUUID)
	if err != nil {
		return domain.Finding{}, err
	}
	if f == nil {
		return domain.Finding{}, ErrNotFound("finding not found")
	}
	if err := s.checkProjectAccess(ctx, f.ProjectUUID); err != nil {
		return domain.Finding{}, err
	}
	return *f, nil
}

type UpdateAnalysisRequest struct {
	State   string `json:"state"`
	Comment string `json:"comment"`
	Author  string `json:"author"`
}

func (s *Service) UpdateFindingAnalysis(ctx context.Context, projectUUID, findingUUID string, req UpdateAnalysisRequest) error {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectTriage); err != nil {
		return err
	}
	current, err := s.GetFindingByUUID(ctx, findingUUID)
	if err != nil {
		return ErrNotFound("finding not found")
	}
	if current.ProjectUUID != projectUUID {
		return ErrNotFound("finding not found")
	}

	oldState := current.AnalysisState
	if err := s.stores.Findings.UpdateAnalysis(ctx, findingUUID, req.State, req.Comment, req.Author); err != nil {
		return err
	}

	suppressed := req.State == "NOT_AFFECTED" || req.State == "FALSE_POSITIVE"
	_ = s.stores.AnalysisAudit.Append(ctx, domain.AnalysisAudit{
		UUID:        newUUID(),
		FindingUUID: findingUUID,
		ProjectUUID: projectUUID,
		OldState:    oldState,
		NewState:    req.State,
		Comment:     req.Comment,
		Author:      req.Author,
		CreatedAt:   time.Now().UTC(),
	})
	_ = suppressed
	return nil
}

func (s *Service) GetFindingAudit(ctx context.Context, findingUUID string) ([]domain.AnalysisAudit, error) {
	if _, err := s.GetFindingByUUID(ctx, findingUUID); err != nil {
		return nil, err
	}
	return s.stores.AnalysisAudit.ListByFinding(ctx, findingUUID)
}

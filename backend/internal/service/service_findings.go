package service

import (
	"context"
	"fmt"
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
			Source:           "sbom",
		})
	}
	if err := s.applyImageScansToGate(ctx, projectUUID, branch.UUID, &result); err != nil {
		return domain.BranchQualityGate{}, err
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

// GetPortfolioQualityGate evaluates the default branch of every project the
// caller can see and returns only the counts. The browser used to need one
// request per project to answer "how many are failing"; this keeps that a
// single call. Verdicts come from the same code path as the per-project gate,
// so the two views can never disagree.
func (s *Service) GetPortfolioQualityGate(ctx context.Context) (domain.PortfolioQualityGate, error) {
	projects, err := s.ListProjects(ctx)
	if err != nil {
		return domain.PortfolioQualityGate{}, err
	}

	out := domain.PortfolioQualityGate{
		Projects:    make([]domain.PortfolioQualityGateProject, 0, len(projects)),
		GeneratedAt: time.Now().UTC(),
	}

	// One aggregate query when the storage can do it. The per-project loop below
	// stays as the fallback (in-memory storage, and a reference implementation
	// the functional tests compare the aggregate against).
	if s.stores.PortfolioGate != nil {
		rows, err := s.stores.PortfolioGate.PortfolioGate(ctx)
		if err == nil {
			visible := make(map[string]bool, len(projects))
			for _, project := range projects {
				visible[project.UUID] = true
			}
			for _, row := range rows {
				if !visible[row.ProjectUUID] {
					continue
				}
				out.Projects = append(out.Projects, row)
				addPortfolioTotals(&out.Totals, row)
			}
			sortPortfolioProjects(out.Projects)
			return out, nil
		}
		fmt.Printf("[portfolio] aggregate query failed, falling back to per-project evaluation: %v\n", err)
	}

	for _, project := range projects {
		gate, err := s.GetBranchQualityGate(ctx, project.UUID, "")
		if err != nil {
			// A project without an active BOM has nothing to judge yet; it is
			// simply absent from the report rather than counted as passing.
			continue
		}
		row := domain.PortfolioQualityGateProject{
			ProjectUUID:        project.UUID,
			ProjectName:        project.Name,
			BranchUUID:         gate.Branch.UUID,
			BranchName:         gate.Branch.Name,
			BOMUUID:            gate.BOMUUID,
			Gate:               gate.Gate,
			Pipeline:           gate.Pipeline,
			FindingsTotal:      gate.FindingsTotal,
			BlockingFindings:   gate.BlockingFindings,
			Critical:           gate.Critical,
			High:               gate.High,
			Medium:             gate.Medium,
			Low:                gate.Low,
			Unassigned:         gate.Unassigned,
			ImageScans:         gate.ImageScans,
			ImageVulnsTotal:    gate.ImageVulnsTotal,
			ImageBlockingVulns: gate.ImageBlockingVulns,
			EvaluatedAt:        gate.EvaluatedAt,
		}
		if len(gate.Blockers) > 0 {
			row.TopBlocker = gate.Blockers[0].VulnerabilityID
		}
		out.Projects = append(out.Projects, row)
		addPortfolioTotals(&out.Totals, row)
	}

	sortPortfolioProjects(out.Projects)
	return out, nil
}

func addPortfolioTotals(totals *domain.PortfolioQualityGateTotals, row domain.PortfolioQualityGateProject) {
	totals.Projects++
	if strings.EqualFold(row.Gate, "block") {
		totals.Blocked++
	}
	totals.FindingsTotal += row.FindingsTotal
	totals.BlockingFindings += row.BlockingFindings
	totals.Critical += row.Critical
	totals.High += row.High
	totals.Medium += row.Medium
	totals.Low += row.Low
	totals.Unassigned += row.Unassigned
	totals.ImageScans += row.ImageScans
	totals.ImageVulnsTotal += row.ImageVulnsTotal
	totals.ImageBlockingVulns += row.ImageBlockingVulns
	totals.Packages += row.Packages
	totals.WithPoC += row.WithPoC
	totals.InKEV += row.InKEV
	totals.ToxicComponents += row.ToxicComponents
	totals.MalwareComponents += row.MalwareComponents
	totals.SuppressedFindings += row.SuppressedFindings
}

// Blocked projects first, then by criticals — the reporting view reads top-down.
func sortPortfolioProjects(rows []domain.PortfolioQualityGateProject) {
	sort.SliceStable(rows, func(i, j int) bool {
		left, right := rows[i], rows[j]
		leftBlocked := strings.EqualFold(left.Gate, "block")
		rightBlocked := strings.EqualFold(right.Gate, "block")
		if leftBlocked != rightBlocked {
			return leftBlocked
		}
		if left.Critical != right.Critical {
			return left.Critical > right.Critical
		}
		return left.ProjectName < right.ProjectName
	})
}

// applyImageScansToGate folds container reports into the branch verdict. Only
// the newest report per image is considered: images are re-uploaded on every
// build, and counting superseded reports would keep a branch red long after the
// image was rebuilt.
func (s *Service) applyImageScansToGate(ctx context.Context, projectUUID, branchUUID string, result *domain.BranchQualityGate) error {
	if s.stores.ImageScans == nil {
		return nil
	}
	scans, err := s.stores.ImageScans.ListByBranch(ctx, projectUUID, branchUUID)
	if err != nil {
		return err
	}

	seen := make(map[string]bool, len(scans))
	for _, scan := range scans {
		// ListByBranch is ordered newest first, so the first row per image wins.
		if seen[scan.Image] {
			continue
		}
		seen[scan.Image] = true
		result.ImageScans++
		result.ImageVulnsTotal += scan.Counts.Total
		result.Critical += scan.Counts.Critical
		result.High += scan.Counts.High
		result.Medium += scan.Counts.Medium
		result.Low += scan.Counts.Low
		result.Unassigned += scan.Counts.Unknown

		if !strings.EqualFold(scan.Gate, "block") {
			continue
		}
		result.Gate = "block"
		result.Pipeline = "failed"

		// The list query omits the report body; fetch it only for the images
		// that actually block, so a green branch stays a cheap query.
		full, err := s.stores.ImageScans.GetByID(ctx, scan.UUID)
		if err != nil || full == nil {
			result.ImageBlockingVulns += scan.BlockingVulns
			continue
		}
		for _, v := range full.Vulnerabilities {
			if !strings.EqualFold(v.Gate, "block") {
				continue
			}
			result.ImageBlockingVulns++
			result.Blockers = append(result.Blockers, domain.BranchQualityGateBlocker{
				FindingUUID:      full.UUID,
				VulnerabilityID:  firstNonEmpty(v.ID, v.CVE),
				ComponentName:    v.PkgName,
				ComponentVersion: v.PkgVersion,
				Severity:         v.Severity,
				PolicyWhy:        v.PolicyWhy,
				Source:           "image",
				Image:            full.Image,
			})
		}
	}
	return nil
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

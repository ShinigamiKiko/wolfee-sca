package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/notify"
)

var imageSeverities = map[string]struct{}{
	"CRITICAL": {}, "HIGH": {}, "MEDIUM": {}, "LOW": {}, "UNKNOWN": {},
}

func normalizeImageSeverity(s string) string {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "NEGLIGIBLE", "INFO", "INFORMATIONAL":
		return "LOW"
	}
	if _, ok := imageSeverities[u]; ok {
		return u
	}
	return "UNKNOWN"
}

func computeImageCounts(vulns []domain.ImageVuln) domain.ImageScanCounts {
	c := domain.ImageScanCounts{}
	for _, v := range vulns {
		switch v.Severity {
		case "CRITICAL":
			c.Critical++
		case "HIGH":
			c.High++
		case "MEDIUM":
			c.Medium++
		case "LOW":
			c.Low++
		default:
			c.Unknown++
		}
	}
	c.Total = len(vulns)
	return c
}

// imageVulnToDomain adapts a stored image finding to the shape the rules engine
// speaks, so container findings are judged by exactly the same thresholds and
// policies as SBOM findings instead of a parallel set of rules.
func imageVulnToDomain(v domain.ImageVuln) domain.Vulnerability {
	out := domain.Vulnerability{
		ID:       v.ID,
		CVE:      v.CVE,
		Summary:  v.Summary,
		Severity: normalizeImageSeverity(v.Severity),
		InKEV:    v.InKev,
		HasPoC:   len(v.PoCs) > 0,
	}
	if v.CVSS != nil {
		out.CVSS3 = *v.CVSS
		out.CVSS3Vector = v.CVSSVector
	}
	if v.EPSS != nil {
		out.EPSS = *v.EPSS
	}
	if v.EPSSPercentile != nil {
		out.EPSSPct = *v.EPSSPercentile
	}
	for _, p := range v.PoCs {
		out.PoCURLs = append(out.PoCURLs, p)
	}
	if len(v.Fixed) > 0 {
		out.FixedVersion = v.Fixed[0]
		out.FixAvailable = true
	}
	return out
}

func imageVulnPackageKey(v domain.ImageVuln) string {
	name := strings.TrimSpace(v.PkgName)
	if name == "" {
		name = strings.TrimSpace(v.Purl)
	}
	if name == "" {
		name = "image"
	}
	return name + "@" + strings.TrimSpace(v.PkgVersion)
}

// evaluateImageGate scores every finding of an image against the project rules.
// Thresholds are applied per package, matching how the SBOM worker evaluates
// per component — otherwise "no more than one critical" would mean something
// different for an image than for a dependency tree.
func (s *Service) evaluateImageGate(scan *domain.ImageScan, cfg domain.RulesConfig) {
	byPackage := make(map[string][]int, len(scan.Vulnerabilities))
	for i, v := range scan.Vulnerabilities {
		key := imageVulnPackageKey(v)
		byPackage[key] = append(byPackage[key], i)
	}

	scan.Gate = "pass"
	scan.BlockingVulns = 0

	for key, indices := range byPackage {
		pkgName := key
		if at := strings.LastIndex(key, "@"); at > 0 {
			pkgName = key[:at]
		}
		vulns := make([]domain.Vulnerability, 0, len(indices))
		for _, i := range indices {
			vulns = append(vulns, imageVulnToDomain(scan.Vulnerabilities[i]))
		}

		preMeta := s.rules.EvaluatePreScan(pkgName, cfg)
		gate := s.rules.EvaluatePostScan(vulns, false, false, cfg, preMeta)

		for _, i := range indices {
			v := &scan.Vulnerabilities[i]
			v.Gate, v.PolicyAction, v.PolicyWhy = gate.Gate, gate.FinalAction, gate.Why
			if suppressed, action, why := imageVulnSuppressed(*v, cfg); suppressed {
				v.Suppressed = true
				v.Gate, v.PolicyAction, v.PolicyWhy = "pass", action, why
			}
			if strings.EqualFold(v.Gate, "block") {
				scan.BlockingVulns++
				scan.Gate = "block"
			}
		}
	}
}

// imageVulnSuppressed applies the project's triage decisions. Without it a CVE
// already accepted for the SBOM would still block the pipeline through the
// image, and the same advisory would need to be silenced twice.
func imageVulnSuppressed(v domain.ImageVuln, cfg domain.RulesConfig) (bool, string, string) {
	ids := map[string]bool{}
	for _, id := range []string{v.ID, v.CVE} {
		if id = strings.ToUpper(strings.TrimSpace(id)); id != "" {
			ids[id] = true
		}
	}
	if len(ids) == 0 {
		return false, "", ""
	}
	for _, ig := range cfg.Ignores {
		vid := strings.ToUpper(strings.TrimSpace(ig.VulnID))
		if vid == "" || ignoreExpired(ig) {
			continue
		}
		if ids[vid] {
			return true, ig.Action, "triaged: " + ig.Note
		}
	}
	return false, "", ""
}

func (s *Service) SaveImageScan(ctx context.Context, scan domain.ImageScan) (*domain.ImageScan, error) {
	if scan.ProjectUUID == "" {
		return nil, ErrBadRequest("projectUuid required")
	}
	if _, err := s.stores.Projects.GetByID(ctx, scan.ProjectUUID); err != nil {
		return nil, ErrNotFound("project not found")
	}
	if err := s.checkProjectPermission(ctx, scan.ProjectUUID, domain.ProjectScan); err != nil {
		return nil, err
	}
	branch, err := s.ResolveBranch(ctx, scan.ProjectUUID, scan.BranchUUID)
	if err != nil {
		return nil, err
	}
	scan.BranchUUID = branch.UUID
	for i := range scan.Vulnerabilities {
		scan.Vulnerabilities[i].Severity = normalizeImageSeverity(scan.Vulnerabilities[i].Severity)
	}
	scan.UUID = newUUID()
	scan.UploadedAt = time.Now().UTC()
	scan.Counts = computeImageCounts(scan.Vulnerabilities)

	cfg, cfgErr := s.loadProjectRulesConfig(ctx, scan.ProjectUUID)
	if cfgErr != nil {
		// A missing rules config must not silently turn into a passing gate.
		return nil, cfgErr
	}
	s.evaluateImageGate(&scan, cfg)

	if err := s.stores.ImageScans.Save(ctx, scan); err != nil {
		return nil, err
	}
	if s.stores.Branches != nil {
		_ = s.stores.Branches.Touch(ctx, branch.UUID, time.Now().UTC())
	}
	s.notifyImageScanComplete(ctx, scan)
	return &scan, nil
}

// notifyImageScanComplete sends the same webhook an SBOM scan sends. Container
// reports used to land silently, so a blocking image never reached the channel
// where the team watches for blocked builds.
func (s *Service) notifyImageScanComplete(ctx context.Context, scan domain.ImageScan) {
	if s.notifier == nil {
		return
	}
	name := scan.ProjectUUID
	if p, err := s.stores.Projects.GetByID(ctx, scan.ProjectUUID); err == nil && p != nil && p.Name != "" {
		name = p.Name
	}

	report := notify.ScanReport{
		ProjectName:   name + " · " + scan.Image,
		ProjectUUID:   scan.ProjectUUID,
		Gate:          gateOrPassValue(scan.Gate),
		TotalFindings: scan.Counts.Total,
		Summary: domain.ImportSummary{
			TotalComponents: scan.Counts.Total,
			FindingsTotal:   scan.Counts.Total,
			CriticalCount:   scan.Counts.Critical,
			HighCount:       scan.Counts.High,
			MediumCount:     scan.Counts.Medium,
			LowCount:        scan.Counts.Low,
			BOMStatus:       "IMAGE",
			ProcessedAt:     scan.UploadedAt,
		},
	}
	for _, v := range scan.Vulnerabilities {
		if !strings.EqualFold(v.Gate, "block") {
			continue
		}
		fixed := ""
		if len(v.Fixed) > 0 {
			fixed = v.Fixed[0]
		}
		report.Findings = append(report.Findings, notify.ReportFinding{
			ID:           firstNonEmpty(v.CVE, v.ID),
			Severity:     v.Severity,
			Component:    v.PkgName,
			Version:      v.PkgVersion,
			FixedVersion: fixed,
			New:          true,
			KEV:          v.InKev,
		})
		if len(report.Findings) >= 10 {
			break
		}
	}

	go func(r notify.ScanReport) {
		bg, cancel := context.WithTimeout(s.backgroundContext(), 30*time.Second)
		defer cancel()
		if err := s.notifier.SendScanReport(bg, r); err != nil {
			fmt.Printf("[notify] image scan webhook failed project=%s err=%v\n", r.ProjectUUID, err)
		}
	}(report)
}

func gateOrPassValue(gate string) string {
	if strings.TrimSpace(gate) == "" {
		return "pass"
	}
	return gate
}

// GetImageFindingsForBranch expresses container findings as regular findings so
// SARIF and VEX exports describe the whole artifact. Only the newest report per
// image counts, matching the branch quality gate.
func (s *Service) GetImageFindingsForBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.Finding, error) {
	if s.stores.ImageScans == nil {
		return nil, nil
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	scans, err := s.stores.ImageScans.ListByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return nil, err
	}

	out := make([]domain.Finding, 0)
	seen := make(map[string]bool, len(scans))
	for _, meta := range scans {
		if seen[meta.Image] {
			continue
		}
		seen[meta.Image] = true
		full, err := s.stores.ImageScans.GetByID(ctx, meta.UUID)
		if err != nil || full == nil {
			continue
		}
		for _, v := range full.Vulnerabilities {
			purl := v.Purl
			if purl == "" {
				purl = v.PkgName + "@" + v.PkgVersion
			}
			out = append(out, domain.Finding{
				UUID:              full.UUID + ":" + firstNonEmpty(v.ID, v.CVE),
				ProjectUUID:       projectUUID,
				ComponentName:     v.PkgName,
				ComponentVersion:  v.PkgVersion,
				ComponentPurl:     purl,
				ComponentRelation: "image:" + full.Image,
				Vulnerability:     imageVulnToDomain(v),
				Gate:              gateOrPassValue(v.Gate),
				PolicyWhy:         v.PolicyWhy,
				Suppressed:        v.Suppressed,
				FoundAt:           full.UploadedAt,
			})
		}
	}
	return out, nil
}

func (s *Service) ListImageScans(ctx context.Context, projectUUID string) ([]domain.ImageScan, error) {
	if err := s.checkProjectAccess(ctx, projectUUID); err != nil {
		return nil, err
	}
	return s.stores.ImageScans.ListByProject(ctx, projectUUID)
}

func (s *Service) ListImageScansForBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.ImageScan, error) {
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	return s.stores.ImageScans.ListByBranch(ctx, projectUUID, branch.UUID)
}

func (s *Service) GetImageScan(ctx context.Context, uuid string) (*domain.ImageScan, error) {
	scan, err := s.stores.ImageScans.GetByID(ctx, uuid)
	if err != nil {
		return nil, err
	}
	if scan != nil {
		if err := s.checkProjectAccess(ctx, scan.ProjectUUID); err != nil {
			return nil, err
		}
	}
	return scan, nil
}

func (s *Service) DeleteImageScan(ctx context.Context, uuid string) error {
	if scan, err := s.stores.ImageScans.GetByID(ctx, uuid); err == nil && scan != nil {
		if aerr := s.checkProjectAccess(ctx, scan.ProjectUUID); aerr != nil {
			return aerr
		}
	}
	return s.stores.ImageScans.Delete(ctx, uuid)
}

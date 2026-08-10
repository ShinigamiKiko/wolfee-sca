package httphandler

import (
	"context"
	"strings"
	"time"

	"sca-go/internal/domain"
	"sca-go/internal/modules"
)

type dtProject struct {
	UUID        string    `json:"uuid"`
	Slug        string    `json:"slug,omitempty"`
	Name        string    `json:"name"`
	Version     string    `json:"version,omitempty"`
	Classifier  string    `json:"classifier"`
	Description string    `json:"description,omitempty"`
	Active      bool      `json:"active"`
	IsLatest    bool      `json:"isLatest"`
	Tags        []dtTag   `json:"tags"`
	ParentRef   *dtParent `json:"parent,omitempty"`
	Metadata    *dtMeta   `json:"metadata,omitempty"`
}

type dtTag struct {
	Name string `json:"name"`
}
type dtParent struct {
	UUID string `json:"uuid"`
}
type dtMeta struct {
	LastBomImport string `json:"lastBomImport,omitempty"`
}

func projectToDTO(p domain.Project) dtProject {
	tags := make([]dtTag, len(p.Tags))
	for i, t := range p.Tags {
		tags[i] = dtTag{Name: t}
	}
	dto := dtProject{
		UUID:        p.UUID,
		Slug:        p.Slug,
		Name:        p.Name,
		Version:     p.Version,
		Classifier:  p.Classifier,
		Description: p.Description,
		Active:      p.Active,
		IsLatest:    p.IsLatest,
		Tags:        tags,
	}
	if p.ParentUUID != "" {
		dto.ParentRef = &dtParent{UUID: p.ParentUUID}
	}
	return dto
}

type dtComponent struct {
	UUID            string   `json:"uuid"`
	Name            string   `json:"name"`
	Version         string   `json:"version,omitempty"`
	ResolvedVersion string   `json:"resolvedVersion,omitempty"`
	Purl            string   `json:"purl,omitempty"`
	PackageURL      string   `json:"packageUrl,omitempty"`
	BomRef          string   `json:"bomRef,omitempty"`
	System          string   `json:"system,omitempty"`
	Relation        string   `json:"relation,omitempty"`
	IsToxic         bool     `json:"isToxic,omitempty"`
	ToxicType       string   `json:"toxicType,omitempty"`
	ToxicDesc       string   `json:"toxicDesc,omitempty"`
	ToxicCommit     string   `json:"toxicCommit,omitempty"`
	IsMalware       bool     `json:"isMalware,omitempty"`
	MalwareID       string   `json:"malwareId,omitempty"`
	MalwareRef      string   `json:"malwareRef,omitempty"`
	MalwareSummary  string   `json:"malwareSummary,omitempty"`
	MalwareSources  []string `json:"malwareSources,omitempty"`
	MalwareMismatch string   `json:"malwareMismatch,omitempty"`
	IsDeprecated    bool     `json:"isDeprecated,omitempty"`
	Licenses        []string `json:"licenses,omitempty"`
	Parents         []string `json:"parents,omitempty"`
	Reachable       string   `json:"reachable,omitempty"`
	ImportSite      string   `json:"importSite,omitempty"`
	ImportLine      string   `json:"importLine,omitempty"`
	PackageUsage    string   `json:"packageUsage,omitempty"`
	Occurrences     []string `json:"occurrences,omitempty"`
	IntroducedBy    string   `json:"introducedBy,omitempty"`
}

func componentToDTO(ctx context.Context, c domain.Component) dtComponent {
	if c.IsToxic && c.ToxicDesc == "" && c.ToxicType == "" {
		if res := modules.CheckToxic(ctx, c.Name); res.Found {
			c.ToxicType = res.ProblemType
			c.ToxicDesc = res.Description
			c.ToxicCommit = res.CommitLink
		}
	}
	return dtComponent{
		UUID:            c.UUID,
		Name:            c.Name,
		Version:         c.Version,
		ResolvedVersion: c.ResolvedVersion,
		Purl:            c.Purl,
		PackageURL:      c.Purl,
		BomRef:          c.BomRef,
		System:          c.System,
		Relation:        c.Relation,
		IsToxic:         c.IsToxic,
		ToxicType:       c.ToxicType,
		ToxicDesc:       c.ToxicDesc,
		ToxicCommit:     c.ToxicCommit,
		IsMalware:       c.IsMalware,
		MalwareID:       c.MalwareID,
		MalwareRef:      c.MalwareRef,
		MalwareSummary:  c.MalwareSummary,
		MalwareSources:  c.MalwareSources,
		MalwareMismatch: c.MalwareMismatch,
		IsDeprecated:    c.IsDeprecated,
		Licenses:        c.Licenses,
		Parents:         c.Parents,
		Reachable:       c.Reachable,
		ImportSite:      c.ImportSite,
		ImportLine:      c.ImportLine,
		PackageUsage:    c.PackageUsage,
		Occurrences:     c.Occurrences,
		IntroducedBy:    c.IntroducedBy,
	}
}

type dtFinding struct {
	UUID              string          `json:"uuid"`
	Component         dtComponent     `json:"component"`
	Vulnerability     dtVulnerability `json:"vulnerability"`
	Analysis          dtAnalysis      `json:"analysis"`
	Attribution       dtAttribution   `json:"attribution"`
	Gate              string          `json:"gate,omitempty"`
	PolicyAction      string          `json:"policyAction,omitempty"`
	PolicyWhy         string          `json:"policyWhy,omitempty"`
	Delta             string          `json:"delta,omitempty"`
	ComponentPurl     string          `json:"componentPurl,omitempty"`
	ComponentRelation string          `json:"componentRelation,omitempty"`
}

type dtVulnerability struct {
	UUID           string   `json:"uuid"`
	Source         string   `json:"source"`
	VulnID         string   `json:"vulnId"`
	Title          string   `json:"title,omitempty"`
	Details        string   `json:"details,omitempty"`
	Published      string   `json:"published,omitempty"`
	Severity       string   `json:"severity"`
	CvssV3         float64  `json:"cvssV3"`
	CvssV3Vector   string   `json:"cvss3Vector,omitempty"`
	CvssV3Scope    string   `json:"cvss3Scope,omitempty"`
	CvssV2         float64  `json:"cvssV2"`
	CvssV2Vector   string   `json:"cvss2Vector,omitempty"`
	CvssV4         float64  `json:"cvssV4,omitempty"`
	CvssV4Vector   string   `json:"cvss4Vector,omitempty"`
	CvssV4Scope    string   `json:"cvss4Scope,omitempty"`
	EpssScore      float64  `json:"epssScore,omitempty"`
	EpssPercentile float64  `json:"epssPercentile,omitempty"`
	CVE            string   `json:"cve,omitempty"`
	GHSA           string   `json:"ghsa,omitempty"`
	KEV            bool     `json:"kev"`
	HasPoC         bool     `json:"hasPoC"`
	IsMalware      bool     `json:"isMalware,omitempty"`
	MalwareRef     string   `json:"malwareRef,omitempty"`
	Fix            string   `json:"fix,omitempty"`
	FixedVersion   string   `json:"fixedVersion,omitempty"`
	FixAvailable   bool     `json:"fixAvailable"`
	Aliases        []string `json:"aliases,omitempty"`
	References     []string `json:"references,omitempty"`
	PoCs           []dtPoC  `json:"pocs,omitempty"`
	FromGrype      bool     `json:"fromGrype,omitempty"`
	Reachable      string   `json:"reachable,omitempty"`
	CallSite       string   `json:"callSite,omitempty"`
	CallLine       string   `json:"callLine,omitempty"`
}

type dtPoC struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Stars int    `json:"stars,omitempty"`
}

type dtAnalysis struct {
	State      string `json:"state"`
	Suppressed bool   `json:"isSuppressed"`
}

type dtAttribution struct {
	AlternateIdentifier string `json:"alternateIdentifier,omitempty"`
}

func findingToDTO(f domain.Finding) dtFinding {
	source := "NVD"
	if f.Vulnerability.FromGrype {
		source = "GRYPE"
	} else if strings.HasPrefix(f.Vulnerability.ID, "GHSA-") || f.Vulnerability.GHSA != "" {
		source = "GITHUB"
	} else if strings.HasPrefix(f.Vulnerability.ID, "OSV-") {
		source = "OSV"
	}

	altID := f.Vulnerability.CVE
	if altID == "" {
		altID = f.Vulnerability.GHSA
	}

	refs := make([]string, 0, len(f.Vulnerability.Refs))
	seenRefs := map[string]bool{}
	for _, r := range f.Vulnerability.Refs {
		r = strings.TrimSpace(r)
		if r == "" || seenRefs[r] {
			continue
		}
		seenRefs[r] = true
		refs = append(refs, r)
	}
	pocs := make([]dtPoC, 0, len(f.Vulnerability.PoCURLs))
	seenPocs := map[string]bool{}
	for _, poc := range f.Vulnerability.PoCURLs {
		u := strings.TrimSpace(poc.URL)
		if u == "" || u == "#" || seenPocs[u] {
			continue
		}
		seenPocs[u] = true
		name := strings.TrimSpace(poc.Name)
		if name == "" {
			name = u
		}
		pocs = append(pocs, dtPoC{Name: name, URL: u, Stars: poc.Stars})
	}

	return dtFinding{
		UUID: f.UUID,
		Component: dtComponent{
			UUID:    f.ComponentUUID,
			Name:    f.ComponentName,
			Version: f.ComponentVersion,
			Purl:    f.ComponentPurl,
		},
		Vulnerability: dtVulnerability{
			UUID:           f.Vulnerability.ID,
			Source:         source,
			VulnID:         f.Vulnerability.ID,
			Title:          f.Vulnerability.Summary,
			Details:        f.Vulnerability.Details,
			Published:      f.Vulnerability.Published,
			Severity:       f.Vulnerability.Severity,
			CvssV3:         f.Vulnerability.CVSS3,
			CvssV3Vector:   f.Vulnerability.CVSS3Vector,
			CvssV3Scope:    f.Vulnerability.CVSS3Scope,
			CvssV2:         f.Vulnerability.CVSS2,
			CvssV2Vector:   f.Vulnerability.CVSS2Vector,
			CvssV4:         f.Vulnerability.CVSS4,
			CvssV4Vector:   f.Vulnerability.CVSS4Vector,
			CvssV4Scope:    f.Vulnerability.CVSS4Scope,
			EpssScore:      f.Vulnerability.EPSS,
			EpssPercentile: f.Vulnerability.EPSSPct,
			CVE:            f.Vulnerability.CVE,
			GHSA:           f.Vulnerability.GHSA,
			KEV:            f.Vulnerability.InKEV,
			HasPoC:         f.Vulnerability.HasPoC,
			IsMalware:      f.Vulnerability.IsMalware,
			MalwareRef:     f.Vulnerability.MalwareRef,
			Fix:            f.Vulnerability.Fix,
			FixedVersion:   f.Vulnerability.FixedVersion,
			FixAvailable:   f.Vulnerability.FixAvailable,
			Aliases:        f.Vulnerability.Aliases,
			References:     refs,
			PoCs:           pocs,
			FromGrype:      f.Vulnerability.FromGrype,
			Reachable:      f.VulnReachable,
			CallSite:       f.CallSite,
			CallLine:       f.CallLine,
		},
		Analysis:          dtAnalysis{State: f.AnalysisState, Suppressed: f.Suppressed},
		Attribution:       dtAttribution{AlternateIdentifier: altID},
		Gate:              f.Gate,
		PolicyAction:      f.PolicyAction,
		PolicyWhy:         f.PolicyWhy,
		Delta:             string(f.Delta),
		ComponentPurl:     f.ComponentPurl,
		ComponentRelation: f.ComponentRelation,
	}
}

type dtBomResponse struct {
	Token      string `json:"token"`
	BranchUUID string `json:"branchUuid,omitempty"`
}

type dtBomStatus struct {
	Processing bool   `json:"processing"`
	Gate       string `json:"gate,omitempty"`
	Pipeline   string `json:"pipeline,omitempty"`
	Error      string `json:"error,omitempty"`
	BOMUUID    string `json:"bomUUID,omitempty"`
}

type dtMetrics struct {
	Components           int       `json:"components"`
	VulnerableComponents int       `json:"vulnerableComponents"`
	Vulnerabilities      int       `json:"vulnerabilities"`
	Critical             int       `json:"critical"`
	High                 int       `json:"high"`
	Medium               int       `json:"medium"`
	Low                  int       `json:"low"`
	Unassigned           int       `json:"unassigned"`
	FindingsTotal        int       `json:"findingsTotal"`
	FindingsAudited      int       `json:"findingsAudited"`
	FindingsUnaudited    int       `json:"findingsUnaudited"`
	FirstOccurrence      time.Time `json:"firstOccurrence"`
	LastOccurrence       time.Time `json:"lastOccurrence"`
}

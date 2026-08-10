package domain

import "time"

type Project struct {
	UUID                string     `json:"uuid"`
	Slug                string     `json:"slug"`
	Name                string     `json:"name"`
	Version             string     `json:"version,omitempty"`
	Classifier          string     `json:"classifier"`
	Description         string     `json:"description,omitempty"`
	Active              bool       `json:"active"`
	IsLatest            bool       `json:"isLatest"`
	ParentUUID          string     `json:"parentUuid,omitempty"`
	Tags                []string   `json:"tags,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
	BranchRetentionDays *int       `json:"branchRetentionDays,omitempty"`
	RescanIntervalHours *int       `json:"rescanIntervalHours,omitempty"`
	GovernanceUpdatedAt *time.Time `json:"governanceUpdatedAt,omitempty"`
	GovernanceUpdatedBy string     `json:"governanceUpdatedBy,omitempty"`
	GovernanceRevision  int        `json:"governanceRevision,omitempty"`
}

type ProjectBranch struct {
	UUID           string    `json:"uuid"`
	ProjectUUID    string    `json:"projectUuid"`
	Name           string    `json:"name"`
	IsDefault      bool      `json:"isDefault"`
	CreatedAt      time.Time `json:"createdAt"`
	LastActivityAt time.Time `json:"lastActivityAt"`
}

type ProjectPermission string

const (
	ProjectBrowse         ProjectPermission = "BROWSE"
	ProjectScan           ProjectPermission = "SCAN"
	ProjectTriage         ProjectPermission = "TRIAGE"
	ProjectManagePolicy   ProjectPermission = "MANAGE_POLICY"
	ProjectManageBranches ProjectPermission = "MANAGE_BRANCHES"
	ProjectAdmin          ProjectPermission = "ADMIN"
)

func AllProjectPermissions() []ProjectPermission {
	return []ProjectPermission{
		ProjectBrowse, ProjectScan, ProjectTriage,
		ProjectManagePolicy, ProjectManageBranches, ProjectAdmin,
	}
}

type ProjectTeamGrant struct {
	TeamID      int64               `json:"teamId"`
	TeamName    string              `json:"teamName,omitempty"`
	Permissions []ProjectPermission `json:"permissions"`
}

type BOMStatus string

const (
	BOMStatusPending    BOMStatus = "PENDING"
	BOMStatusActive     BOMStatus = "ACTIVE"
	BOMStatusSuperseded BOMStatus = "SUPERSEDED"
	BOMStatusPartial    BOMStatus = "PARTIAL"
	BOMStatusFailed     BOMStatus = "FAILED"
)

type BOM struct {
	UUID        string         `json:"uuid"`
	ProjectUUID string         `json:"projectUuid"`
	BranchUUID  string         `json:"branchUuid,omitempty"`
	UploadedAt  time.Time      `json:"uploadedAt"`
	Format      string         `json:"format"`
	Hash        string         `json:"hash,omitempty"`
	Status      BOMStatus      `json:"status"`
	Summary     *ImportSummary `json:"summary,omitempty"`
	Raw         []byte         `json:"-"`
}

type ImportSummary struct {
	TotalComponents      int       `json:"totalComponents"`
	ParsedComponents     int       `json:"parsedComponents"`
	SkippedComponents    int       `json:"skippedComponents"`
	UnknownComponents    int       `json:"unknownComponents"`
	ScanFailedComponents int       `json:"scanFailedComponents"`
	// SystemComponents counts OS packages (deb/rpm/apk/alpm) found in an SBOM
	// uploaded to the dependency endpoint. They are never scanned here — that
	// is what the image-scan endpoint is for — so the number exists to tell the
	// user why their report looks empty instead of leaving them guessing.
	SystemComponents int `json:"systemComponents"`
	// ScanMode is "sbom" when the uploaded document already carried findings and
	// they were taken as-is, or "scanner" when this server resolved them.
	ScanMode string `json:"scanMode,omitempty"`
	FindingsTotal        int       `json:"findingsTotal"`
	NewFindings          int       `json:"newFindings"`
	FixedFindings        int       `json:"fixedFindings"`
	UnchangedFindings    int       `json:"unchangedFindings"`
	DirectDeps           int       `json:"directDeps"`
	TransitiveDeps       int       `json:"transitiveDeps"`
	CriticalCount        int       `json:"criticalCount"`
	HighCount            int       `json:"highCount"`
	MediumCount          int       `json:"mediumCount"`
	LowCount             int       `json:"lowCount"`
	BOMStatus            string    `json:"bomStatus,omitempty"`
	DurationMs           int64     `json:"durationMs"`
	ProcessedAt          time.Time `json:"processedAt"`
}

type Component struct {
	UUID            string   `json:"uuid"`
	ProjectUUID     string   `json:"projectUuid"`
	BOMUUID         string   `json:"bomUuid"`
	Purl            string   `json:"purl"`
	BomRef          string   `json:"bomRef,omitempty"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	ResolvedVersion string   `json:"resolvedVersion"`
	System          string   `json:"system"`
	Relation        string   `json:"relation"`
	IsToxic         bool     `json:"isToxic"`
	ToxicType       string   `json:"toxicType,omitempty"`
	ToxicDesc       string   `json:"toxicDesc,omitempty"`
	ToxicCommit     string   `json:"toxicCommit,omitempty"`
	IsMalware       bool     `json:"isMalware"`
	MalwareID       string   `json:"malwareId,omitempty"`
	MalwareRef      string   `json:"malwareRef,omitempty"`
	MalwareSummary  string   `json:"malwareSummary,omitempty"`
	MalwareSources  []string `json:"malwareSources,omitempty"`
	MalwareMismatch string   `json:"malwareMismatch,omitempty"`
	IsDeprecated    bool     `json:"isDeprecated"`
	Licenses        []string `json:"licenses,omitempty"`
	FixedVersion    string   `json:"fixedVersion,omitempty"`
	FixAvailable    bool     `json:"fixAvailable"`
	Parents         []string `json:"parents,omitempty"`
	Reachable       string   `json:"reachable,omitempty"`
	ImportSite      string   `json:"importSite,omitempty"`
	ImportLine      string   `json:"importLine,omitempty"`
	PackageUsage    string   `json:"packageUsage,omitempty"`
	Occurrences     []string `json:"occurrences,omitempty"`
	IntroducedBy    string   `json:"introducedBy,omitempty"`
}

type ComponentEdge struct {
	ProjectUUID string `json:"projectUuid"`
	BOMUUID     string `json:"bomUuid"`
	ParentPurl  string `json:"parentPurl"`
	ChildPurl   string `json:"childPurl"`
	Source      string `json:"source"`
}

type Vulnerability struct {
	ID           string   `json:"id"`
	CVE          string   `json:"cve,omitempty"`
	GHSA         string   `json:"ghsa,omitempty"`
	CanonicalID  string   `json:"canonicalId,omitempty"`
	Summary      string   `json:"summary"`
	Details      string   `json:"details,omitempty"`
	Published    string   `json:"published,omitempty"`
	Severity     string   `json:"severity"`
	CVSS3        float64  `json:"cvss3,omitempty"`
	CVSS3Vector  string   `json:"cvss3Vector,omitempty"`
	CVSS3Scope   string   `json:"cvss3Scope,omitempty"`
	CVSS2        float64  `json:"cvss2,omitempty"`
	CVSS2Vector  string   `json:"cvss2Vector,omitempty"`
	CVSS4        float64  `json:"cvss4,omitempty"`
	CVSS4Vector  string   `json:"cvss4Vector,omitempty"`
	CVSS4Scope   string   `json:"cvss4Scope,omitempty"`
	EPSS         float64  `json:"epss,omitempty"`
	EPSSPct      float64  `json:"epssPct,omitempty"`
	InKEV        bool     `json:"inKev"`
	HasPoC       bool     `json:"hasPoc"`
	PoCURLs      []PoCURL `json:"pocUrls,omitempty"`
	IsMalware    bool     `json:"isMalware,omitempty"`
	MalwareRef   string   `json:"malwareRef,omitempty"`
	Fix          string   `json:"fix,omitempty"`
	FixedVersion string   `json:"fixedVersion,omitempty"`
	FixAvailable bool     `json:"fixAvailable"`
	Aliases      []string `json:"aliases,omitempty"`
	Refs         []string `json:"refs,omitempty"`
	FromGrype    bool     `json:"fromGrype,omitempty"`
	AffectsPkg   string   `json:"affectsPkg,omitempty"`
	AffectsVer   string   `json:"affectsVer,omitempty"`
	AffectsSys   string   `json:"affectsSys,omitempty"`
}

type PoCURL struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Stars int    `json:"stars,omitempty"`
}

type FindingDelta string

const (
	DeltaNew       FindingDelta = "NEW"
	DeltaFixed     FindingDelta = "FIXED"
	DeltaUnchanged FindingDelta = "UNCHANGED"
)

type Finding struct {
	UUID              string        `json:"uuid"`
	ProjectUUID       string        `json:"projectUuid"`
	BOMUUID           string        `json:"bomUuid"`
	ComponentUUID     string        `json:"componentUuid"`
	ComponentName     string        `json:"componentName"`
	ComponentVersion  string        `json:"componentVersion"`
	ComponentPurl     string        `json:"componentPurl,omitempty"`
	ComponentRelation string        `json:"componentRelation,omitempty"`
	Vulnerability     Vulnerability `json:"vulnerability"`
	VulnReachable     string        `json:"vulnReachable,omitempty"`
	CallSite          string        `json:"callSite,omitempty"`
	CallLine          string        `json:"callLine,omitempty"`
	Suppressed        bool          `json:"suppressed"`
	AnalysisState     string        `json:"analysisState"`
	AnalysisComment   string        `json:"analysisComment,omitempty"`
	AnalysisBy        string        `json:"analysisBy,omitempty"`
	AnalysisAt        *time.Time    `json:"analysisAt,omitempty"`
	Delta             FindingDelta  `json:"delta,omitempty"`
	Gate              string        `json:"gate"`
	PolicyAction      string        `json:"policyAction"`
	PolicyWhy         string        `json:"policyWhy,omitempty"`
	FoundAt           time.Time     `json:"foundAt"`
}

type BranchQualityGateFinding struct {
	FindingUUID      string       `json:"findingUuid"`
	BranchUUID       string       `json:"branchUuid"`
	BranchName       string       `json:"branchName"`
	VulnerabilityID  string       `json:"vulnerabilityId"`
	CVE              string       `json:"cve,omitempty"`
	GHSA             string       `json:"ghsa,omitempty"`
	Title            string       `json:"title,omitempty"`
	ComponentName    string       `json:"componentName"`
	ComponentVersion string       `json:"componentVersion"`
	Severity         string       `json:"severity"`
	CVSS             float64      `json:"cvss"`
	CVSSVersion      string       `json:"cvssVersion,omitempty"`
	CVSSVector       string       `json:"cvssVector,omitempty"`
	Gate             string       `json:"gate"`
	PolicyAction     string       `json:"policyAction"`
	PolicyWhy        string       `json:"policyWhy,omitempty"`
	Delta            FindingDelta `json:"delta,omitempty"`
}

type BranchQualityGateBlocker struct {
	FindingUUID      string `json:"findingUuid"`
	VulnerabilityID  string `json:"vulnerabilityId"`
	ComponentName    string `json:"componentName"`
	ComponentVersion string `json:"componentVersion"`
	Severity         string `json:"severity"`
	PolicyWhy        string `json:"policyWhy,omitempty"`
	// Source is "sbom" or "image" — a pipeline needs to know whether the
	// blocker came from the dependency tree or from a container report.
	Source string `json:"source,omitempty"`
	Image  string `json:"image,omitempty"`
}

type BranchQualityGate struct {
	ProjectUUID      string                     `json:"projectUuid"`
	Branch           ProjectBranch              `json:"branch"`
	BOMUUID          string                     `json:"bomUuid"`
	BOMStatus        BOMStatus                  `json:"bomStatus"`
	Gate             string                     `json:"gate"`
	Pipeline         string                     `json:"pipeline"`
	FindingsTotal    int                        `json:"findingsTotal"`
	BlockingFindings int                        `json:"blockingFindings"`
	Critical         int                        `json:"critical"`
	High             int                        `json:"high"`
	Medium           int                        `json:"medium"`
	Low              int                        `json:"low"`
	Unassigned       int                        `json:"unassigned"`
	EvaluatedAt      time.Time                  `json:"evaluatedAt"`
	Findings         []BranchQualityGateFinding `json:"findings"`
	Blockers         []BranchQualityGateBlocker `json:"blockers"`

	// Container image reports evaluated alongside the SBOM. Only the newest
	// report per image counts — an old upload must not block a branch forever.
	ImageScans         int `json:"imageScans"`
	ImageVulnsTotal    int `json:"imageVulnsTotal"`
	ImageBlockingVulns int `json:"imageBlockingVulns"`
	Packages           int `json:"packages"`
	WithPoC            int `json:"withPoc"`
	InKEV              int `json:"inKev"`
	ToxicComponents    int `json:"toxicComponents"`
	MalwareComponents  int `json:"malwareComponents"`
	SuppressedFindings int `json:"suppressedFindings"`
}

// PortfolioQualityGateProject is one project's verdict without the per-finding
// detail — the portfolio view needs the numbers, not thousands of findings.
type PortfolioQualityGateProject struct {
	ProjectUUID        string    `json:"projectUuid"`
	ProjectName        string    `json:"projectName"`
	BranchUUID         string    `json:"branchUuid,omitempty"`
	BranchName         string    `json:"branchName,omitempty"`
	BOMUUID            string    `json:"bomUuid,omitempty"`
	Gate               string    `json:"gate"`
	Pipeline           string    `json:"pipeline"`
	FindingsTotal      int       `json:"findingsTotal"`
	BlockingFindings   int       `json:"blockingFindings"`
	Critical           int       `json:"critical"`
	High               int       `json:"high"`
	Medium             int       `json:"medium"`
	Low                int       `json:"low"`
	Unassigned         int       `json:"unassigned"`
	ImageScans         int       `json:"imageScans"`
	ImageVulnsTotal    int       `json:"imageVulnsTotal"`
	ImageBlockingVulns int       `json:"imageBlockingVulns"`
	TopBlocker         string    `json:"topBlocker,omitempty"`
	EvaluatedAt        time.Time `json:"evaluatedAt"`

	// Portfolio-level metrics. The reporting view used to compute these in the
	// browser from whatever the store had loaded, which quietly excluded both
	// container findings and projects the user had not opened.
	Packages           int `json:"packages"`
	WithPoC            int `json:"withPoc"`
	InKEV              int `json:"inKev"`
	ToxicComponents    int `json:"toxicComponents"`
	MalwareComponents  int `json:"malwareComponents"`
	SuppressedFindings int `json:"suppressedFindings"`
}

type PortfolioQualityGateTotals struct {
	Projects           int `json:"projects"`
	Blocked            int `json:"blocked"`
	FindingsTotal      int `json:"findingsTotal"`
	BlockingFindings   int `json:"blockingFindings"`
	Critical           int `json:"critical"`
	High               int `json:"high"`
	Medium             int `json:"medium"`
	Low                int `json:"low"`
	Unassigned         int `json:"unassigned"`
	ImageScans         int `json:"imageScans"`
	ImageVulnsTotal    int `json:"imageVulnsTotal"`
	ImageBlockingVulns int `json:"imageBlockingVulns"`
	Packages           int `json:"packages"`
	WithPoC            int `json:"withPoc"`
	InKEV              int `json:"inKev"`
	ToxicComponents    int `json:"toxicComponents"`
	MalwareComponents  int `json:"malwareComponents"`
	SuppressedFindings int `json:"suppressedFindings"`
}

// PortfolioQualityGate answers "which projects are red right now" in a single
// request, so the portfolio view does not fan out one call per project.
type PortfolioQualityGate struct {
	Projects    []PortfolioQualityGateProject `json:"projects"`
	Totals      PortfolioQualityGateTotals    `json:"totals"`
	GeneratedAt time.Time                     `json:"generatedAt"`
}

type AnalysisAudit struct {
	UUID        string    `json:"uuid"`
	FindingUUID string    `json:"findingUuid"`
	ProjectUUID string    `json:"projectUuid"`
	OldState    string    `json:"oldState"`
	NewState    string    `json:"newState"`
	Comment     string    `json:"comment,omitempty"`
	Author      string    `json:"author,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

type JobStatus string

const (
	JobPending    JobStatus = "PENDING"
	JobProcessing JobStatus = "PROCESSING"
	JobDone       JobStatus = "DONE"
	JobFailed     JobStatus = "FAILED"
)

type Job struct {
	UUID            string    `json:"uuid"`
	ProjectUUID     string    `json:"projectUuid"`
	BranchUUID      string    `json:"branchUuid,omitempty"`
	BOMUUID         string    `json:"bomUuid"`
	PreviousBOMUUID string    `json:"previousBomUuid,omitempty"`
	Status          JobStatus `json:"status"`
	Error           string    `json:"error,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

type RuleCondition struct {
	Key   string `json:"key"`
	Op    string `json:"op"`
	Val   string `json:"val"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

type PolicyRule struct {
	ID         string          `json:"id"`
	Priority   int             `json:"priority"`
	Name       string          `json:"name"`
	Desc       string          `json:"desc"`
	Conds      []RuleCondition `json:"conds"`
	Action     string          `json:"action"`
	Enabled    bool            `json:"enabled"`
	Scope      string          `json:"scope"`
	ProjectIDs []string        `json:"projectIds,omitempty"`
	Tags       []string        `json:"tags,omitempty"`
}

type IgnoreEntry struct {
	ID      string  `json:"id"`
	VulnID  string  `json:"vulnId,omitempty"`
	Sub     string  `json:"sub,omitempty"`
	Note    string  `json:"note"`
	Action  string  `json:"action"`
	Scope   string  `json:"scope"`
	Expires *string `json:"expires"`
	Expired bool    `json:"expired,omitempty"`
}

type Thresholds struct {
	Crit            int  `json:"crit"`
	High            int  `json:"high"`
	Med             int  `json:"med"`
	Epss            int  `json:"epss"`
	Kev             bool `json:"kev"`
	Toxic           bool `json:"toxic"`
	Malware         bool `json:"malware"`
	Poc             bool `json:"poc"`
	OnlyNewFindings bool `json:"onlyNewFindings"`
	OnlyDirectDeps  bool `json:"onlyDirectDeps"`
	OnlyWithFix     bool `json:"onlyWithFix"`
}

type RulesConfig struct {
	Policies   []PolicyRule  `json:"policies"`
	Ignores    []IgnoreEntry `json:"ignores"`
	Thresholds Thresholds    `json:"thresholds"`
}

func DefaultRulesConfig() RulesConfig {
	return RulesConfig{
		Policies: []PolicyRule{},
		Ignores:  []IgnoreEntry{},
		Thresholds: Thresholds{
			Crit: 0, High: 3, Med: 10, Epss: 7,
			Kev: true, Toxic: true, Malware: true, Poc: true,
		},
	}
}

type GateResult struct {
	ScanSkipped bool           `json:"scanSkipped"`
	FinalAction string         `json:"finalAction"`
	Gate        string         `json:"gate"`
	Pipeline    string         `json:"pipeline"`
	Why         string         `json:"why,omitempty"`
	Reasons     []string       `json:"reasons,omitempty"`
	MatchedBy   string         `json:"matchedBy,omitempty"`
	Decisions   []GateDecision `json:"decisions,omitempty"`
}

type GateDecision struct {
	Source  string `json:"source"`
	RuleID  string `json:"ruleId,omitempty"`
	Name    string `json:"name,omitempty"`
	Matched bool   `json:"matched"`
	Action  string `json:"action"`
	Message string `json:"message"`
}

type ImageVuln struct {
	ID             string   `json:"id"`
	CVE            string   `json:"cve,omitempty"`
	Severity       string   `json:"severity"`
	CVSS           *float64 `json:"cvss,omitempty"`
	CVSSVector     string   `json:"cvssVector,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Fixed          []string `json:"fixed,omitempty"`
	Reference      string   `json:"reference,omitempty"`
	InKev          bool     `json:"inKev,omitempty"`
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epssPercentile,omitempty"`
	PkgName        string   `json:"pkgName,omitempty"`
	PkgVersion     string   `json:"pkgVersion,omitempty"`
	Purl           string   `json:"purl,omitempty"`
	SeveritySource string   `json:"severitySource,omitempty"`
	PoCs           []PoCURL `json:"pocs,omitempty"`
	Licenses       []string `json:"licenses,omitempty"`
	LayerDigest    string   `json:"layerDigest,omitempty"`
	LayerCreatedBy string   `json:"layerCreatedBy,omitempty"`
	PkgType        string   `json:"pkgType,omitempty"`

	// Gate verdict, evaluated against the project rules when the scan is
	// uploaded — the same treatment SBOM findings get.
	Gate         string `json:"gate,omitempty"`
	PolicyAction string `json:"policyAction,omitempty"`
	PolicyWhy    string `json:"policyWhy,omitempty"`
	Suppressed   bool   `json:"suppressed,omitempty"`
}

type ImageScanCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Total    int `json:"total"`
}

type ImageScan struct {
	UUID            string          `json:"id"`
	ProjectUUID     string          `json:"projectUuid"`
	BranchUUID      string          `json:"branchUuid,omitempty"`
	Image           string          `json:"image"`
	Scanner         string          `json:"scanner"`
	ScannedAt       *time.Time      `json:"scannedAt,omitempty"`
	UploadedAt      time.Time       `json:"uploadedAt"`
	Counts          ImageScanCounts `json:"counts"`
	Gate            string          `json:"gate"`
	BlockingVulns   int             `json:"blockingVulns"`
	Vulnerabilities []ImageVuln     `json:"vulnerabilities,omitempty"`
}

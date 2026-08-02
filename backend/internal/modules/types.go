package modules

type PackageInfo struct {
	Description  string   `json:"description"`
	HomepageURL  string   `json:"homepageUrl"`
	Licenses     []string `json:"licenses"`
	Links        []Link   `json:"links"`
	PublishedAt  string   `json:"publishedAt"`
	IsDefault    bool     `json:"isDefault"`
	IsDeprecated bool     `json:"isDeprecated"`
}

type Link struct {
	URL   string `json:"url"`
	Label string `json:"label,omitempty"`
}

type Dependency struct {
	Name     string   `json:"name"`
	System   string   `json:"system"`
	Version  string   `json:"version"`
	Relation string   `json:"relation"`
	Parents  []string `json:"parents,omitempty"`
}

type Vuln struct {
	ID           string   `json:"id"`
	Summary      string   `json:"summary"`
	Details      string   `json:"details"`
	Published    string   `json:"published"`
	Severity     string   `json:"severity"`
	Fix          string   `json:"fix"`
	FixedVersion string   `json:"-"`
	Aliases      []string `json:"aliases"`
	Refs         []string `json:"refs"`
	CVE          string   `json:"cve"`
	Functions    []string `json:"functions,omitempty"`
	CVSSScore    float64  `json:"cvssScore,omitempty"`
	CVSSVector   string   `json:"cvssVector,omitempty"`
	CVSSVersion  string   `json:"cvssVersion,omitempty"`
	// Version metadata is internal scanner evidence and is not exposed in the API.
	VersionRanges    []string `json:"-"`
	AffectedVersions []string `json:"-"`
}

type ToxicResult struct {
	Found       bool   `json:"found"`
	ProblemType string `json:"problem_type,omitempty"`
	Description string `json:"description,omitempty"`
	CommitLink  string `json:"commit_link,omitempty"`
	Name        string `json:"name,omitempty"`
}

type MalwareSource struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	URL      string `json:"url,omitempty"`
	Modified string `json:"modified,omitempty"`
}

type MalwareResult struct {
	Found       bool            `json:"found"`
	ID          string          `json:"id,omitempty"`
	Summary     string          `json:"summary,omitempty"`
	Severity    string          `json:"severity,omitempty"`
	Reference   string          `json:"reference,omitempty"`
	Aliases     []string        `json:"aliases,omitempty"`
	Sources     []MalwareSource `json:"sources,omitempty"`
	Discrepancy string          `json:"discrepancy,omitempty"`
}

type EPSSScore struct {
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

type CVSSEntry struct {
	CVSS3         *CVSSData `json:"cvss3"`
	CVSS2         *CVSSData `json:"cvss2"`
	Description   string    `json:"description"`
	VersionRanges []string  `json:"-"`
}

type CVSSData struct {
	Score    float64 `json:"score"`
	Vector   string  `json:"vector"`
	Severity string  `json:"severity"`
	Version  string  `json:"version,omitempty"`
}

type PoCRepo struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Stars int    `json:"stars"`
}

type EnrichedVuln struct {
	Vuln
	EPSS       *EPSSScore `json:"epss"`
	CVSS       *CVSSEntry `json:"cvss"`
	InKEV      bool       `json:"inKev"`
	PoCs       []PoCRepo  `json:"pocs"`
	IsMalware  bool       `json:"isMalware,omitempty"`
	MalwareRef string     `json:"malwareRef,omitempty"`
}

type SeverityCounts struct {
	CRITICAL int `json:"CRITICAL"`
	HIGH     int `json:"HIGH"`
	MEDIUM   int `json:"MEDIUM"`
	LOW      int `json:"LOW"`
	UNKNOWN  int `json:"UNKNOWN"`
}

type ScannedDep struct {
	Dependency
	Toxic       ToxicResult    `json:"toxic"`
	Malware     MalwareResult  `json:"malware"`
	TopSeverity string         `json:"topSeverity"`
	VulnCount   int            `json:"vulnCount"`
	Counts      SeverityCounts `json:"counts"`
	Vulns       []EnrichedVuln `json:"vulns"`
}

type ScanSummary struct {
	TotalDeps  int `json:"totalDeps"`
	DirectDeps int `json:"directDeps"`
	WithVulns  int `json:"withVulns"`
	Toxic      int `json:"toxic"`
	Malware    int `json:"malware"`
	CRITICAL   int `json:"CRITICAL"`
	HIGH       int `json:"HIGH"`
	MEDIUM     int `json:"MEDIUM"`
	LOW        int `json:"LOW"`
}

type ScanResult struct {
	Package          string        `json:"package"`
	System           string        `json:"system"`
	RequestedVersion string        `json:"requestedVersion"`
	ResolvedVersion  string        `json:"resolvedVersion"`
	ScannedAt        string        `json:"scannedAt"`
	Toxic            ToxicResult   `json:"toxic"`
	Malware          MalwareResult `json:"malware"`
	Info             PackageInfo   `json:"info"`
	Summary          ScanSummary   `json:"summary"`
	Deps             []ScannedDep  `json:"deps"`
}

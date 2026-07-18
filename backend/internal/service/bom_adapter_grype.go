package service

import (
	"encoding/json"
	"fmt"
	"strings"
)

type grypeArtifact struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Type      string `json:"type"`
	PURL      string `json:"purl"`
	Locations []struct {
		Path string `json:"path"`
	} `json:"locations"`
	Language string `json:"language"`
}

type grypeCVSSEntry struct {
	Source  string `json:"source"`
	Type    string `json:"type"`
	Version string `json:"version"`
	Vector  string `json:"vector"`
	Metrics struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"metrics"`
}

type grypeEPSSEntry struct {
	CVE        string  `json:"cve"`
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

type grypeVulnRef struct {
	ID          string           `json:"id"`
	DataSource  string           `json:"dataSource"`
	Namespace   string           `json:"namespace"`
	Severity    string           `json:"severity"`
	URLs        []string         `json:"urls"`
	Description string           `json:"description"`
	CVSS        []grypeCVSSEntry `json:"cvss"`
	EPSS        []grypeEPSSEntry `json:"epss"`
	Fix         struct {
		Versions []string `json:"versions"`
		State    string   `json:"state"`
	} `json:"fix"`
}

type grypeRptMatch struct {
	Vulnerability          grypeVulnRef   `json:"vulnerability"`
	RelatedVulnerabilities []grypeVulnRef `json:"relatedVulnerabilities"`
	Artifact               grypeArtifact  `json:"artifact"`
}

type grypeReport struct {
	Matches    []grypeRptMatch `json:"matches"`
	Descriptor *struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"descriptor"`
	Source *struct {
		Type   string `json:"type"`
		Target any    `json:"target"`
	} `json:"source"`
}

func looksLikeGrypeReport(raw []byte) bool {
	var probe struct {
		Matches    []json.RawMessage `json:"matches"`
		Descriptor *struct {
			Name string `json:"name"`
		} `json:"descriptor"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	if probe.Matches == nil {
		return false
	}
	if probe.Descriptor == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(probe.Descriptor.Name), "grype")
}

func parseGrypeReport(raw []byte) ([]byte, error) {
	var rep grypeReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("decode grype JSON: %w", err)
	}
	type cdxVuln struct {
		ID           string   `json:"id"`
		Aliases      []string `json:"aliases,omitempty"`
		Title        string   `json:"title,omitempty"`
		Summary      string   `json:"summary,omitempty"`
		Description  string   `json:"description,omitempty"`
		Severity     string   `json:"severity,omitempty"`
		CVSS         float64  `json:"cvss,omitempty"`
		CVSSVector   string   `json:"cvssVector,omitempty"`
		CVSSV3       float64  `json:"cvssV3,omitempty"`
		EPSS         float64  `json:"epss,omitempty"`
		EPSSPct      float64  `json:"epssPercentile,omitempty"`
		Fixed        []string `json:"fixed,omitempty"`
		Fix          string   `json:"fix,omitempty"`
		FixAvailable bool     `json:"fixAvailable,omitempty"`
		References   []string `json:"references,omitempty"`
	}
	type cdxComponent struct {
		BomRef          string    `json:"bom-ref,omitempty"`
		Type            string    `json:"type"`
		Name            string    `json:"name"`
		Version         string    `json:"version,omitempty"`
		Purl            string    `json:"purl,omitempty"`
		Scope           string    `json:"scope,omitempty"`
		Vulnerabilities []cdxVuln `json:"vulnerabilities,omitempty"`
	}
	type cdxDep struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn,omitempty"`
	}
	type cdxMetaComp struct {
		BomRef string `json:"bom-ref,omitempty"`
		Type   string `json:"type"`
		Name   string `json:"name"`
	}
	type cdxToolComp struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
	}
	type cdxMeta struct {
		Tools struct {
			Components []cdxToolComp `json:"components,omitempty"`
		} `json:"tools,omitempty"`
		Component *cdxMetaComp `json:"component,omitempty"`
	}
	type cdxDoc struct {
		BomFormat    string         `json:"bomFormat"`
		SpecVersion  string         `json:"specVersion"`
		Version      int            `json:"version"`
		Metadata     cdxMeta        `json:"metadata"`
		Components   []cdxComponent `json:"components"`
		Dependencies []cdxDep       `json:"dependencies,omitempty"`
	}

	artifactKey := func(a grypeArtifact) string {
		n := strings.TrimSpace(a.Name)
		v := strings.TrimSpace(a.Version)
		if n == "" {
			return ""
		}
		return n + "@" + v
	}
	purlFor := func(a grypeArtifact) string {
		if p := strings.TrimSpace(a.PURL); p != "" {
			if strings.Contains(p, "@") || strings.TrimSpace(a.Version) == "" {
				return p
			}
			return p + "@" + a.Version
		}
		return ""
	}

	rootRef := "wolfee:grype:root"
	srcTarget := ""
	if rep.Source != nil {
		if s, ok := rep.Source.Target.(string); ok {
			srcTarget = s
		}
	}
	if srcTarget != "" && srcTarget != "." {
		rootRef = "wolfee:grype:root:" + srcTarget
	}

	compByKey := make(map[string]*cdxComponent)
	order := make([]string, 0, 32)
	for _, m := range rep.Matches {
		key := artifactKey(m.Artifact)
		if key == "" {
			continue
		}
		comp, exists := compByKey[key]
		if !exists {
			comp = &cdxComponent{
				BomRef:  key,
				Type:    "library",
				Name:    strings.TrimSpace(m.Artifact.Name),
				Version: strings.TrimSpace(m.Artifact.Version),
				Purl:    purlFor(m.Artifact),
				Scope:   "required",
			}
			compByKey[key] = comp
			order = append(order, key)
		}
		comp.Vulnerabilities = append(comp.Vulnerabilities, buildGrypeCDXVuln(m))
	}

	doc := cdxDoc{
		BomFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
	}
	grypeVer := ""
	if rep.Descriptor != nil {
		grypeVer = rep.Descriptor.Version
	}
	doc.Metadata.Tools.Components = []cdxToolComp{{Type: "application", Name: "grype", Version: grypeVer}}
	rootName := srcTarget
	if rootName == "" || rootName == "." {
		rootName = "grype-scan"
	}
	doc.Metadata.Component = &cdxMetaComp{BomRef: rootRef, Type: "application", Name: rootName}

	doc.Components = make([]cdxComponent, 0, len(order))
	for _, k := range order {
		doc.Components = append(doc.Components, *compByKey[k])
	}
	doc.Dependencies = make([]cdxDep, 0, len(order)+1)
	rootChildren := make([]string, 0, len(order))
	for _, k := range order {
		rootChildren = append(rootChildren, k)
	}
	doc.Dependencies = append(doc.Dependencies, cdxDep{Ref: rootRef, DependsOn: rootChildren})
	for _, k := range order {
		doc.Dependencies = append(doc.Dependencies, cdxDep{Ref: k})
	}
	return json.Marshal(doc)
}

func buildGrypeCDXVuln(m grypeRptMatch) struct {
	ID           string   `json:"id"`
	Aliases      []string `json:"aliases,omitempty"`
	Title        string   `json:"title,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Description  string   `json:"description,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	CVSS         float64  `json:"cvss,omitempty"`
	CVSSVector   string   `json:"cvssVector,omitempty"`
	CVSSV3       float64  `json:"cvssV3,omitempty"`
	EPSS         float64  `json:"epss,omitempty"`
	EPSSPct      float64  `json:"epssPercentile,omitempty"`
	Fixed        []string `json:"fixed,omitempty"`
	Fix          string   `json:"fix,omitempty"`
	FixAvailable bool     `json:"fixAvailable,omitempty"`
	References   []string `json:"references,omitempty"`
} {
	var out struct {
		ID           string   `json:"id"`
		Aliases      []string `json:"aliases,omitempty"`
		Title        string   `json:"title,omitempty"`
		Summary      string   `json:"summary,omitempty"`
		Description  string   `json:"description,omitempty"`
		Severity     string   `json:"severity,omitempty"`
		CVSS         float64  `json:"cvss,omitempty"`
		CVSSVector   string   `json:"cvssVector,omitempty"`
		CVSSV3       float64  `json:"cvssV3,omitempty"`
		EPSS         float64  `json:"epss,omitempty"`
		EPSSPct      float64  `json:"epssPercentile,omitempty"`
		Fixed        []string `json:"fixed,omitempty"`
		Fix          string   `json:"fix,omitempty"`
		FixAvailable bool     `json:"fixAvailable,omitempty"`
		References   []string `json:"references,omitempty"`
	}
	v := m.Vulnerability
	out.ID = strings.TrimSpace(v.ID)
	for _, rv := range m.RelatedVulnerabilities {
		if id := strings.TrimSpace(rv.ID); id != "" && id != out.ID {
			out.Aliases = append(out.Aliases, id)
		}
	}
	out.Description = strings.TrimSpace(v.Description)
	out.Summary = out.Description
	if i := strings.IndexAny(out.Summary, "\n\r"); i > 0 {
		out.Summary = out.Summary[:i]
	}
	out.Title = out.Summary
	out.Severity = strings.ToUpper(strings.TrimSpace(v.Severity))
	out.References = append(out.References, v.URLs...)
	for _, rv := range m.RelatedVulnerabilities {
		out.References = append(out.References, rv.URLs...)
	}
	out.Fix = strings.Join(v.Fix.Versions, ", ")
	out.Fixed = append([]string{}, v.Fix.Versions...)
	out.FixAvailable = len(v.Fix.Versions) > 0
	var bestV3 float64
	var bestVector string
	all := append([]grypeCVSSEntry{}, v.CVSS...)
	for _, rv := range m.RelatedVulnerabilities {
		all = append(all, rv.CVSS...)
	}
	for _, c := range all {
		if !strings.HasPrefix(strings.TrimSpace(c.Version), "3") {
			continue
		}
		if c.Metrics.BaseScore > bestV3 {
			bestV3 = c.Metrics.BaseScore
			bestVector = c.Vector
		}
	}
	out.CVSSV3 = bestV3
	out.CVSS = bestV3
	out.CVSSVector = bestVector
	allEPSS := append([]grypeEPSSEntry{}, v.EPSS...)
	for _, rv := range m.RelatedVulnerabilities {
		allEPSS = append(allEPSS, rv.EPSS...)
	}
	for _, e := range allEPSS {
		if e.EPSS > out.EPSS {
			out.EPSS = e.EPSS
			out.EPSSPct = e.Percentile
		}
	}
	return out
}

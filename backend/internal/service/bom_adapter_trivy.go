package service

import (
	"encoding/json"
	"fmt"
	"strings"
)

func looksLikeTrivyReport(raw []byte) bool {
	var probe struct {
		SchemaVersion *int              `json:"SchemaVersion"`
		ArtifactType  string            `json:"ArtifactType"`
		Results       []json.RawMessage `json:"Results"`
		Trivy         *struct {
			Version string `json:"Version"`
		} `json:"Trivy"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	if probe.SchemaVersion == nil {
		return false
	}
	if probe.Trivy == nil && probe.ArtifactType == "" {
		return false
	}
	return true
}

type trivyIdentifier struct {
	PURL string `json:"PURL"`
	UID  string `json:"UID"`
}

type trivyCVSS struct {
	V2Vector  string  `json:"V2Vector"`
	V2Score   float64 `json:"V2Score"`
	V3Vector  string  `json:"V3Vector"`
	V3Score   float64 `json:"V3Score"`
	V40Vector string  `json:"V40Vector"`
	V40Score  float64 `json:"V40Score"`
}

type trivyPackage struct {
	ID           string          `json:"ID"`
	Name         string          `json:"Name"`
	Version      string          `json:"Version"`
	Identifier   trivyIdentifier `json:"Identifier"`
	Relationship string          `json:"Relationship"`
	DependsOn    []string        `json:"DependsOn"`
}

type trivyVuln struct {
	VulnerabilityID  string               `json:"VulnerabilityID"`
	VendorIDs        []string             `json:"VendorIDs"`
	PkgID            string               `json:"PkgID"`
	PkgName          string               `json:"PkgName"`
	PkgIdentifier    trivyIdentifier      `json:"PkgIdentifier"`
	InstalledVersion string               `json:"InstalledVersion"`
	FixedVersion     string               `json:"FixedVersion"`
	Status           string               `json:"Status"`
	PrimaryURL       string               `json:"PrimaryURL"`
	Title            string               `json:"Title"`
	Description      string               `json:"Description"`
	Severity         string               `json:"Severity"`
	CVSS             map[string]trivyCVSS `json:"CVSS"`
	References       []string             `json:"References"`
	PublishedDate    string               `json:"PublishedDate"`
}

type trivyResult struct {
	Target          string         `json:"Target"`
	Class           string         `json:"Class"`
	Type            string         `json:"Type"`
	Packages        []trivyPackage `json:"Packages"`
	Vulnerabilities []trivyVuln    `json:"Vulnerabilities"`
}

type trivyReport struct {
	SchemaVersion int    `json:"SchemaVersion"`
	ArtifactName  string `json:"ArtifactName"`
	ArtifactType  string `json:"ArtifactType"`
	CreatedAt     string `json:"CreatedAt"`
	Trivy         *struct {
		Version string `json:"Version"`
	} `json:"Trivy"`
	Results []trivyResult `json:"Results"`
}

func parseTrivyReport(raw []byte) ([]byte, error) {
	var rep trivyReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("decode trivy JSON: %w", err)
	}

	type cdxLicense struct {
		License struct {
			ID string `json:"id,omitempty"`
		} `json:"license"`
	}
	type cdxVuln struct {
		ID            string   `json:"id"`
		Aliases       []string `json:"aliases,omitempty"`
		Title         string   `json:"title,omitempty"`
		Summary       string   `json:"summary,omitempty"`
		Description   string   `json:"description,omitempty"`
		Severity      string   `json:"severity,omitempty"`
		CVSS          float64  `json:"cvss,omitempty"`
		CVSSVector    string   `json:"cvssVector,omitempty"`
		CVSSV3        float64  `json:"cvssV3,omitempty"`
		CVSSV2        float64  `json:"cvssV2,omitempty"`
		CVSSV4        float64  `json:"cvssV4,omitempty"`
		Fixed         []string `json:"fixed,omitempty"`
		Fix           string   `json:"fix,omitempty"`
		References    []string `json:"references,omitempty"`
		PublishedDate string   `json:"publishedDate,omitempty"`
		PrimaryURL    string   `json:"primaryURL,omitempty"`
	}
	type cdxComponent struct {
		BomRef          string       `json:"bom-ref,omitempty"`
		Type            string       `json:"type"`
		Name            string       `json:"name"`
		Version         string       `json:"version,omitempty"`
		Purl            string       `json:"purl,omitempty"`
		Scope           string       `json:"scope,omitempty"`
		Licenses        []cdxLicense `json:"licenses,omitempty"`
		Vulnerabilities []cdxVuln    `json:"vulnerabilities,omitempty"`
	}
	type cdxDep struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn,omitempty"`
	}
	type cdxMetadataComponent struct {
		BomRef string `json:"bom-ref,omitempty"`
		Type   string `json:"type"`
		Name   string `json:"name"`
	}
	type cdxToolComponent struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
	}
	type cdxMetadata struct {
		Timestamp string `json:"timestamp,omitempty"`
		Tools     struct {
			Components []cdxToolComponent `json:"components,omitempty"`
		} `json:"tools,omitempty"`
		Component *cdxMetadataComponent `json:"component,omitempty"`
	}
	type cdxDoc struct {
		BomFormat    string         `json:"bomFormat"`
		SpecVersion  string         `json:"specVersion"`
		Version      int            `json:"version"`
		Metadata     cdxMetadata    `json:"metadata"`
		Components   []cdxComponent `json:"components"`
		Dependencies []cdxDep       `json:"dependencies,omitempty"`
	}

	doc := cdxDoc{
		BomFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
	}
	doc.Metadata.Timestamp = strings.TrimSpace(rep.CreatedAt)
	trivyVersion := ""
	if rep.Trivy != nil {
		trivyVersion = rep.Trivy.Version
	}
	doc.Metadata.Tools.Components = []cdxToolComponent{
		{Type: "application", Name: "trivy", Version: trivyVersion},
	}
	rootName := strings.TrimSpace(rep.ArtifactName)
	if rootName == "" || rootName == "." {
		rootName = "trivy-scan"
	}
	rootRef := "wolfee:trivy:root:" + rootName
	doc.Metadata.Component = &cdxMetadataComponent{
		BomRef: rootRef,
		Type:   "application",
		Name:   rootName,
	}

	componentByRef := make(map[string]*cdxComponent)
	depsByRef := make(map[string]map[string]struct{})
	order := make([]string, 0, 128)
	rootChildren := make(map[string]struct{})

	for _, res := range rep.Results {
		for i := range res.Packages {
			p := res.Packages[i]
			ref := trivyPackageRef(p)
			if ref == "" {
				continue
			}
			name := strings.TrimSpace(p.Name)
			version := strings.TrimSpace(p.Version)
			if version == "" {
				_, _, vFromPurl, _ := parsePurl(strings.TrimSpace(p.Identifier.PURL))
				version = vFromPurl
			}
			purl := normalizeTrivyPurl(p.Identifier.PURL, version, res.Type)
			scope := ""
			rel := strings.ToLower(strings.TrimSpace(p.Relationship))
			if rel == "root" || rel == "direct" {
				scope = "required"
				rootChildren[ref] = struct{}{}
			} else if rel == "indirect" || rel == "transitive" {
				scope = "optional"
			}
			if _, ok := componentByRef[ref]; !ok {
				comp := &cdxComponent{
					BomRef:  ref,
					Type:    "library",
					Name:    name,
					Version: version,
					Purl:    purl,
					Scope:   scope,
				}
				componentByRef[ref] = comp
				order = append(order, ref)
			} else if scope == "required" {
				componentByRef[ref].Scope = "required"
			}
			if depsByRef[ref] == nil {
				depsByRef[ref] = make(map[string]struct{})
			}
			for _, dep := range p.DependsOn {
				dep = strings.TrimSpace(dep)
				if dep == "" {
					continue
				}
				depsByRef[ref][dep] = struct{}{}
			}
		}

		for _, v := range res.Vulnerabilities {
			ref := trivyVulnPkgRef(v)
			comp := componentByRef[ref]
			if comp == nil {
				name := strings.TrimSpace(v.PkgName)
				version := strings.TrimSpace(v.InstalledVersion)
				if name == "" && ref == "" {
					continue
				}
				purl := normalizeTrivyPurl(v.PkgIdentifier.PURL, version, res.Type)
				if ref == "" {
					if name != "" && version != "" {
						ref = name + "@" + version
					} else if purl != "" {
						ref = purl
					} else {
						continue
					}
				}
				comp = &cdxComponent{
					BomRef:  ref,
					Type:    "library",
					Name:    name,
					Version: version,
					Purl:    purl,
					Scope:   "required",
				}
				componentByRef[ref] = comp
				order = append(order, ref)
			}
			comp.Vulnerabilities = append(comp.Vulnerabilities, buildCDXVuln(v))
		}
	}

	doc.Components = make([]cdxComponent, 0, len(order))
	for _, ref := range order {
		doc.Components = append(doc.Components, *componentByRef[ref])
	}
	doc.Dependencies = make([]cdxDep, 0, len(order)+1)
	rootDependsOn := make([]string, 0, len(rootChildren))
	for ref := range rootChildren {
		rootDependsOn = append(rootDependsOn, ref)
	}
	doc.Dependencies = append(doc.Dependencies, cdxDep{Ref: rootRef, DependsOn: rootDependsOn})
	for _, ref := range order {
		depSet := depsByRef[ref]
		if len(depSet) == 0 {
			doc.Dependencies = append(doc.Dependencies, cdxDep{Ref: ref})
			continue
		}
		children := make([]string, 0, len(depSet))
		for d := range depSet {
			children = append(children, d)
		}
		doc.Dependencies = append(doc.Dependencies, cdxDep{Ref: ref, DependsOn: children})
	}

	return json.Marshal(doc)
}

func trivyPackageRef(p trivyPackage) string {
	id := strings.TrimSpace(p.ID)
	if id != "" {
		return id
	}
	name := strings.TrimSpace(p.Name)
	version := strings.TrimSpace(p.Version)
	if name != "" && version != "" {
		return name + "@" + version
	}
	if purl := strings.TrimSpace(p.Identifier.PURL); purl != "" {
		return purl
	}
	return ""
}

func trivyVulnPkgRef(v trivyVuln) string {
	if id := strings.TrimSpace(v.PkgID); id != "" {
		return id
	}
	name := strings.TrimSpace(v.PkgName)
	version := strings.TrimSpace(v.InstalledVersion)
	if name != "" && version != "" {
		return name + "@" + version
	}
	if purl := strings.TrimSpace(v.PkgIdentifier.PURL); purl != "" {
		return purl
	}
	return ""
}

func normalizeTrivyPurl(purl, fallbackVersion, trivyType string) string {
	purl = strings.TrimSpace(purl)
	if purl == "" {
		return ""
	}
	if strings.Contains(purl, "@") {
		return purl
	}
	if fallbackVersion = strings.TrimSpace(fallbackVersion); fallbackVersion != "" {
		return purl + "@" + fallbackVersion
	}
	return purl
}

func buildCDXVuln(v trivyVuln) struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases,omitempty"`
	Title         string   `json:"title,omitempty"`
	Summary       string   `json:"summary,omitempty"`
	Description   string   `json:"description,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	CVSS          float64  `json:"cvss,omitempty"`
	CVSSVector    string   `json:"cvssVector,omitempty"`
	CVSSV3        float64  `json:"cvssV3,omitempty"`
	CVSSV2        float64  `json:"cvssV2,omitempty"`
	CVSSV4        float64  `json:"cvssV4,omitempty"`
	Fixed         []string `json:"fixed,omitempty"`
	Fix           string   `json:"fix,omitempty"`
	References    []string `json:"references,omitempty"`
	PublishedDate string   `json:"publishedDate,omitempty"`
	PrimaryURL    string   `json:"primaryURL,omitempty"`
} {
	var out struct {
		ID            string   `json:"id"`
		Aliases       []string `json:"aliases,omitempty"`
		Title         string   `json:"title,omitempty"`
		Summary       string   `json:"summary,omitempty"`
		Description   string   `json:"description,omitempty"`
		Severity      string   `json:"severity,omitempty"`
		CVSS          float64  `json:"cvss,omitempty"`
		CVSSVector    string   `json:"cvssVector,omitempty"`
		CVSSV3        float64  `json:"cvssV3,omitempty"`
		CVSSV2        float64  `json:"cvssV2,omitempty"`
		CVSSV4        float64  `json:"cvssV4,omitempty"`
		Fixed         []string `json:"fixed,omitempty"`
		Fix           string   `json:"fix,omitempty"`
		References    []string `json:"references,omitempty"`
		PublishedDate string   `json:"publishedDate,omitempty"`
		PrimaryURL    string   `json:"primaryURL,omitempty"`
	}
	out.ID = strings.TrimSpace(v.VulnerabilityID)
	out.Title = strings.TrimSpace(v.Title)
	out.Summary = out.Title
	out.Description = strings.TrimSpace(v.Description)
	out.Severity = strings.ToUpper(strings.TrimSpace(v.Severity))
	out.PublishedDate = strings.TrimSpace(v.PublishedDate)
	out.PrimaryURL = strings.TrimSpace(v.PrimaryURL)
	for _, a := range v.VendorIDs {
		a = strings.TrimSpace(a)
		if a == "" || a == out.ID {
			continue
		}
		out.Aliases = append(out.Aliases, a)
	}
	for _, r := range v.References {
		r = strings.TrimSpace(r)
		if r != "" {
			out.References = append(out.References, r)
		}
	}
	if fx := strings.TrimSpace(v.FixedVersion); fx != "" {
		parts := strings.Split(fx, ",")
		for _, p := range parts {
			if pv := strings.TrimSpace(p); pv != "" {
				out.Fixed = append(out.Fixed, pv)
			}
		}
		out.Fix = fx
	}
	var bestV3 float64
	var bestV3Vector string
	var bestV2 float64
	var bestV4 float64
	preferred := []string{"nvd", "ghsa", "redhat", "bitnami"}
	pickedNVD := false
	if nvd, ok := v.CVSS["nvd"]; ok && nvd.V3Score > 0 {
		bestV3 = nvd.V3Score
		bestV3Vector = nvd.V3Vector
		pickedNVD = true
	}
	if !pickedNVD {
		for _, src := range preferred {
			if c, ok := v.CVSS[src]; ok && c.V3Score > bestV3 {
				bestV3 = c.V3Score
				bestV3Vector = c.V3Vector
			}
		}
	}
	for _, c := range v.CVSS {
		if !pickedNVD && c.V3Score > bestV3 {
			bestV3 = c.V3Score
			bestV3Vector = c.V3Vector
		}
		if c.V2Score > bestV2 {
			bestV2 = c.V2Score
		}
		if c.V40Score > bestV4 {
			bestV4 = c.V40Score
		}
	}
	out.CVSSV3 = bestV3
	out.CVSSV2 = bestV2
	out.CVSSV4 = bestV4
	out.CVSS = bestV3
	out.CVSSVector = bestV3Vector
	return out
}

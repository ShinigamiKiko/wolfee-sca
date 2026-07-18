package service

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
)

func validateCycloneDX(raw []byte) ([]byte, int, error) {
	const (
		maxComponents       = 5000
		maxDependencies     = 20000
		maxFieldLengthBytes = 1024
	)
	normalized := raw
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, 0, fmt.Errorf("empty BOM")
	}
	if trimmed[0] == '<' {
		converted, err := cyclonedxXMLToJSON(trimmed)
		if err != nil {
			return nil, 0, err
		}
		normalized = converted
	} else if looksLikeTrivyReport(trimmed) {
		parsed, err := parseTrivyReport(trimmed)
		if err != nil {
			return nil, 0, fmt.Errorf("parse Trivy report: %w", err)
		}
		normalized = parsed
	} else if looksLikeGrypeReport(trimmed) {
		parsed, err := parseGrypeReport(trimmed)
		if err != nil {
			return nil, 0, fmt.Errorf("parse Grype report: %w", err)
		}
		normalized = parsed
	}

	var doc struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Document    struct {
			BomFormat   string `json:"bomFormat"`
			SpecVersion string `json:"specVersion"`
		} `json:"document"`
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Purl    string `json:"purl"`
			BomRef  string `json:"bom-ref"`
		} `json:"components"`
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(normalized, &doc); err != nil {
		return nil, 0, fmt.Errorf("invalid JSON: %w", err)
	}
	bomFormat := doc.BomFormat
	if bomFormat == "" {
		bomFormat = doc.Document.BomFormat
	}
	specVersion := doc.SpecVersion
	if specVersion == "" {
		specVersion = doc.Document.SpecVersion
	}
	if bomFormat != "CycloneDX" {
		if bomFormat == "" {
			return nil, 0, fmt.Errorf("missing 'bomFormat' field — expected CycloneDX JSON")
		}
		return nil, 0, fmt.Errorf("unsupported bomFormat %q — only CycloneDX is supported", bomFormat)
	}
	if specVersion == "" {
		return nil, 0, fmt.Errorf("missing 'specVersion' field")
	}
	allowed := map[string]bool{"1.3": true, "1.4": true, "1.5": true, "1.6": true, "1.7": true}
	if !allowed[specVersion] {
		return nil, 0, fmt.Errorf("unsupported specVersion %q", specVersion)
	}
	if len(doc.Components) > maxComponents {
		return nil, 0, fmt.Errorf("too many components: %d (max %d)", len(doc.Components), maxComponents)
	}
	if len(doc.Dependencies) > maxDependencies {
		return nil, 0, fmt.Errorf("too many dependency links: %d (max %d)", len(doc.Dependencies), maxDependencies)
	}
	for i, c := range doc.Components {
		if len(c.Name) > maxFieldLengthBytes || len(c.Version) > maxFieldLengthBytes ||
			len(c.Purl) > maxFieldLengthBytes || len(c.BomRef) > maxFieldLengthBytes {
			return nil, 0, fmt.Errorf("component[%d] has oversized fields", i)
		}
		if strings.TrimSpace(c.Name) == "" && strings.TrimSpace(c.Purl) == "" {
			return nil, 0, fmt.Errorf("component[%d] must contain name or purl", i)
		}
	}
	return normalized, len(doc.Components), nil
}

func cyclonedxXMLToJSON(raw []byte) ([]byte, error) {
	var x struct {
		XMLName      xml.Name `xml:"bom"`
		XMLNS        string   `xml:"xmlns,attr"`
		SerialNumber string   `xml:"serialNumber,attr"`
		Version      int      `xml:"version,attr"`
		Metadata     struct {
			Timestamp string `xml:"timestamp"`
			Component *struct {
				BomRef  string `xml:"bom-ref,attr"`
				Type    string `xml:"type,attr"`
				Name    string `xml:"name"`
				Group   string `xml:"group"`
				Version string `xml:"version"`
				Purl    string `xml:"purl"`
			} `xml:"component"`
		} `xml:"metadata"`
		Components []struct {
			Type    string `xml:"type,attr"`
			Group   string `xml:"group"`
			Name    string `xml:"name"`
			Version string `xml:"version"`
			Purl    string `xml:"purl"`
			BomRef  string `xml:"bom-ref,attr"`
			Scope   string `xml:"scope"`
		} `xml:"components>component"`
		Dependencies []struct {
			Ref      string `xml:"ref,attr"`
			Children []struct {
				Ref string `xml:"ref,attr"`
			} `xml:"dependency"`
		} `xml:"dependencies>dependency"`
	}
	if err := xml.Unmarshal(raw, &x); err != nil {
		return nil, fmt.Errorf("invalid XML: %w", err)
	}
	specVersion := ""
	if x.XMLNS != "" {
		parts := strings.Split(strings.TrimSpace(x.XMLNS), "/")
		specVersion = parts[len(parts)-1]
	}
	if specVersion == "" {
		return nil, fmt.Errorf("missing CycloneDX XML namespace version")
	}

	out := struct {
		BomFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber,omitempty"`
		Version      int    `json:"version"`
		Metadata     struct {
			Timestamp string `json:"timestamp,omitempty"`
			Component *struct {
				Type    string `json:"type,omitempty"`
				Group   string `json:"group,omitempty"`
				Name    string `json:"name,omitempty"`
				Version string `json:"version,omitempty"`
				Purl    string `json:"purl,omitempty"`
				BomRef  string `json:"bom-ref,omitempty"`
			} `json:"component,omitempty"`
		} `json:"metadata,omitempty"`
		Components []struct {
			Type    string `json:"type"`
			Group   string `json:"group,omitempty"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Purl    string `json:"purl,omitempty"`
			BomRef  string `json:"bom-ref,omitempty"`
			Scope   string `json:"scope,omitempty"`
		} `json:"components,omitempty"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn,omitempty"`
		} `json:"dependencies,omitempty"`
	}{
		BomFormat:    "CycloneDX",
		SpecVersion:  specVersion,
		SerialNumber: x.SerialNumber,
		Version:      x.Version,
	}
	if out.Version == 0 {
		out.Version = 1
	}
	out.Metadata.Timestamp = strings.TrimSpace(x.Metadata.Timestamp)
	if x.Metadata.Component != nil {
		out.Metadata.Component = &struct {
			Type    string `json:"type,omitempty"`
			Group   string `json:"group,omitempty"`
			Name    string `json:"name,omitempty"`
			Version string `json:"version,omitempty"`
			Purl    string `json:"purl,omitempty"`
			BomRef  string `json:"bom-ref,omitempty"`
		}{
			Type:    strings.TrimSpace(x.Metadata.Component.Type),
			Group:   strings.TrimSpace(x.Metadata.Component.Group),
			Name:    strings.TrimSpace(x.Metadata.Component.Name),
			Version: strings.TrimSpace(x.Metadata.Component.Version),
			Purl:    strings.TrimSpace(x.Metadata.Component.Purl),
			BomRef:  strings.TrimSpace(x.Metadata.Component.BomRef),
		}
	}
	out.Components = make([]struct {
		Type    string `json:"type"`
		Group   string `json:"group,omitempty"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl,omitempty"`
		BomRef  string `json:"bom-ref,omitempty"`
		Scope   string `json:"scope,omitempty"`
	}, 0, len(x.Components))
	for _, c := range x.Components {
		componentType := strings.TrimSpace(c.Type)
		if componentType == "" {
			componentType = "library"
		}
		name := strings.TrimSpace(c.Name)
		version := strings.TrimSpace(c.Version)
		purl := strings.TrimSpace(c.Purl)
		if (name == "" || version == "") && purl != "" {
			fbName, fbVer := artifactIdentity("", "", purl)
			if name == "" {
				name = fbName
			}
			if version == "" {
				version = fbVer
			}
		}
		lt := strings.ToLower(componentType)
		if purl == "" && (lt == "file" || lt == "operating-system" || lt == "device" || lt == "firmware" || looksLikeFilesystemPath(name)) {
			continue
		}
		out.Components = append(out.Components, struct {
			Type    string `json:"type"`
			Group   string `json:"group,omitempty"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Purl    string `json:"purl,omitempty"`
			BomRef  string `json:"bom-ref,omitempty"`
			Scope   string `json:"scope,omitempty"`
		}{
			Type:    componentType,
			Group:   strings.TrimSpace(c.Group),
			Name:    name,
			Version: version,
			Purl:    purl,
			BomRef:  c.BomRef,
			Scope:   c.Scope,
		})
	}
	out.Dependencies = make([]struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn,omitempty"`
	}, 0, len(x.Dependencies))
	for _, d := range x.Dependencies {
		item := struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn,omitempty"`
		}{Ref: d.Ref}
		if len(d.Children) > 0 {
			item.DependsOn = make([]string, 0, len(d.Children))
			for _, c := range d.Children {
				item.DependsOn = append(item.DependsOn, c.Ref)
			}
		}
		out.Dependencies = append(out.Dependencies, item)
	}

	normalized, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("convert XML to JSON: %w", err)
	}
	return normalized, nil
}

func looksLikeFilesystemPath(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
		return true
	}
	if len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	if strings.ContainsAny(s, "\\") {
		return true
	}
	lower := strings.ToLower(s)
	for _, suf := range []string{
		".lock", ".json", ".toml", ".txt", ".xml", ".yaml", ".yml",
		"package.json", "yarn.lock", "pnpm-lock.yaml", "gemfile.lock",
		"requirements.txt", "go.sum", "go.mod", "pom.xml", "build.gradle",
		"cargo.lock", "poetry.lock", "pipfile.lock",
	} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

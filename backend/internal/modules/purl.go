package modules

import (
	"fmt"
	"strings"
)

func BuildPURL(d Dependency) string {
	sys := strings.ToUpper(d.System)
	name := d.Name
	ver := d.Version

	switch sys {
	case "NPM":
		encoded := strings.ReplaceAll(name, "@", "%40")
		encoded = strings.ReplaceAll(encoded, "/", "%2F")
		return fmt.Sprintf("pkg:npm/%s@%s", encoded, ver)
	case "PYPI":
		return fmt.Sprintf("pkg:pypi/%s@%s", strings.ToLower(name), ver)
	case "GO":
		return fmt.Sprintf("pkg:golang/%s@%s", name, ver)
	case "CARGO":
		return fmt.Sprintf("pkg:cargo/%s@%s", name, ver)
	case "MAVEN":
		parts := strings.SplitN(name, ":", 2)
		if len(parts) == 2 {
			return fmt.Sprintf("pkg:maven/%s/%s@%s", parts[0], parts[1], ver)
		}
		return fmt.Sprintf("pkg:maven/%s@%s", name, ver)
	case "NUGET":
		return fmt.Sprintf("pkg:nuget/%s@%s", name, ver)
	case "PACKAGIST":
		return fmt.Sprintf("pkg:composer/%s@%s", name, ver)
	case "RUBYGEMS":
		return fmt.Sprintf("pkg:gem/%s@%s", name, ver)
	case "SWIFT":
		return fmt.Sprintf("pkg:swift/%s@%s", name, ver)
	}
	return ""
}

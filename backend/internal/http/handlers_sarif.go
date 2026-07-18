package httphandler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"sca-go/internal/domain"
)

func writeSARIF(w http.ResponseWriter, projectID string, findings []domain.Finding) {
	type sarifResult struct {
		RuleID  string `json:"ruleId"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
		Level string `json:"level"`
	}
	type sarif struct {
		Version string `json:"version"`
		Schema  string `json:"$schema"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
			Results []sarifResult `json:"results"`
		} `json:"runs"`
	}

	var results []sarifResult
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		level := "warning"
		switch strings.ToUpper(f.Vulnerability.Severity) {
		case "CRITICAL", "HIGH":
			level = "error"
		case "LOW":
			level = "note"
		}
		sr := sarifResult{RuleID: f.Vulnerability.ID, Level: level}
		sr.Message.Text = fmt.Sprintf("%s in %s@%s: %s", f.Vulnerability.ID, f.ComponentName, f.ComponentVersion, f.Vulnerability.Summary)
		results = append(results, sr)
	}
	if results == nil {
		results = []sarifResult{}
	}

	out := sarif{
		Version: "2.1.0",
		Schema:  "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
	}
	out.Runs = []struct {
		Tool struct {
			Driver struct {
				Name string `json:"name"`
			} `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	}{{Results: results}}
	out.Runs[0].Tool.Driver.Name = "Wolfee SCA"

	w.Header().Set("Content-Type", "application/sarif+json")
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(out)
}

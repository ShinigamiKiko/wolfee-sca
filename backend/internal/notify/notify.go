package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"sca-go/internal/domain"
)

type Kind string

const (
	KindMattermost Kind = "mattermost"
	KindSlack      Kind = "slack"
	KindRocketChat Kind = "rocketchat"
	KindDiscord    Kind = "discord"
)

type Config struct {
	URL            string
	Kind           Kind
	OnlyActionable bool
	BaseURL        string
	Timeout        time.Duration
}

type ScanReport struct {
	ProjectName   string
	ProjectUUID   string
	Gate          string
	Summary       domain.ImportSummary
	Findings      []ReportFinding
	TotalFindings int
}

type ReportFinding struct {
	ID           string
	Severity     string
	Component    string
	Version      string
	FixedVersion string
	New          bool
	KEV          bool
}

type Webhook struct {
	cfg    Config
	client *http.Client
	logger *log.Logger
}

func New(cfg Config, logger *log.Logger) *Webhook {
	if cfg.Kind == "" {
		cfg.Kind = KindMattermost
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Webhook{cfg: cfg, client: &http.Client{Timeout: cfg.Timeout}, logger: logger}
}

func (w *Webhook) actionable(r ScanReport) bool {
	return r.Summary.NewFindings > 0 || r.Summary.CriticalCount > 0 || strings.EqualFold(r.Gate, "block")
}

func (w *Webhook) SendScanReport(ctx context.Context, r ScanReport) error {
	if w == nil || w.cfg.URL == "" {
		return nil
	}
	if w.cfg.OnlyActionable && !w.actionable(r) {
		return nil
	}

	var payload any
	if w.cfg.Kind == KindDiscord {
		payload = w.discordPayload(r)
	} else {
		payload = w.slackPayload(r)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

func (w *Webhook) projectLink(r ScanReport) string {
	if w.cfg.BaseURL == "" || r.ProjectUUID == "" {
		return ""
	}
	return strings.TrimRight(w.cfg.BaseURL, "/") + "/project/" + r.ProjectUUID
}

func previewLine(r ScanReport) string {
	s := r.Summary
	tag := ""
	if s.CriticalCount > 0 {
		tag = fmt.Sprintf(" — %d critical", s.CriticalCount)
	} else if strings.EqualFold(r.Gate, "block") {
		tag = " — gate blocked"
	}
	return fmt.Sprintf("SCA scan: %s%s", r.ProjectName, tag)
}

type slackAttachment struct {
	Color     string `json:"color,omitempty"`
	Title     string `json:"title,omitempty"`
	TitleLink string `json:"title_link,omitempty"`
	Text      string `json:"text,omitempty"`
	Footer    string `json:"footer,omitempty"`
	TS        int64  `json:"ts,omitempty"`
}
type slackMessage struct {
	Text        string            `json:"text,omitempty"`
	Attachments []slackAttachment `json:"attachments"`
}

func (w *Webhook) slackPayload(r ScanReport) slackMessage {
	body := summaryLine(r)
	if fb := findingsBlock(r); fb != "" {
		body += "\n\n*Vulnerabilities*\n" + fb
	}
	att := slackAttachment{
		Color:     worstColorHex(r.Summary, r.Gate),
		Title:     "SCA scan complete — " + r.ProjectName,
		TitleLink: w.projectLink(r),
		Text:      body,
		Footer:    "Wolfee SCA",
		TS:        time.Now().Unix(),
	}
	return slackMessage{Text: previewLine(r), Attachments: []slackAttachment{att}}
}

type discordEmbed struct {
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
	Color       int    `json:"color,omitempty"`
}
type discordMessage struct {
	Content string         `json:"content,omitempty"`
	Embeds  []discordEmbed `json:"embeds"`
}

func (w *Webhook) discordPayload(r ScanReport) discordMessage {
	desc := summaryLine(r)
	if fb := findingsBlock(r); fb != "" {
		desc += "\n\n**Vulnerabilities**\n" + fb
	}
	emb := discordEmbed{
		Title:       "SCA scan complete — " + r.ProjectName,
		URL:         w.projectLink(r),
		Color:       worstColorInt(r.Summary, r.Gate),
		Description: desc,
	}
	return discordMessage{Content: previewLine(r), Embeds: []discordEmbed{emb}}
}

func summaryLine(r ScanReport) string {
	s := r.Summary
	return fmt.Sprintf("Critical %d · High %d · Medium %d · Low %d\nnew %d · fixed %d · %d components · %s",
		s.CriticalCount, s.HighCount, s.MediumCount, s.LowCount,
		s.NewFindings, s.FixedFindings, s.ParsedComponents, gateLabel(r.Gate))
}

func sevEmoji(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return "🔴"
	case "HIGH":
		return "🟠"
	case "MEDIUM":
		return "🟡"
	case "LOW":
		return "🔵"
	default:
		return "⚪"
	}
}

func findingsBlock(r ScanReport) string {
	if len(r.Findings) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(sevEmoji(f.Severity))
		b.WriteString(" ")
		b.WriteString(f.ID)
		if f.Component != "" {
			b.WriteString(" — ")
			b.WriteString(f.Component)
			if f.Version != "" {
				b.WriteString("@")
				b.WriteString(f.Version)
			}
		}
		var tags []string
		if f.New {
			tags = append(tags, "NEW")
		}
		if f.KEV {
			tags = append(tags, "KEV")
		}
		if f.FixedVersion != "" {
			tags = append(tags, "fix "+f.FixedVersion)
		}
		if len(tags) > 0 {
			b.WriteString("  · ")
			b.WriteString(strings.Join(tags, " · "))
		}
		b.WriteString("\n")
	}
	if r.TotalFindings > len(r.Findings) {
		fmt.Fprintf(&b, "…and %d more", r.TotalFindings-len(r.Findings))
	}
	return strings.TrimRight(b.String(), "\n")
}

func gateLabel(gate string) string {
	if strings.EqualFold(gate, "block") {
		return "⛔ BLOCK"
	}
	return "✅ pass"
}

func worstColorHex(s domain.ImportSummary, gate string) string {
	switch {
	case s.CriticalCount > 0 || strings.EqualFold(gate, "block"):
		return "#e0284a"
	case s.HighCount > 0:
		return "#f5871f"
	case s.MediumCount > 0:
		return "#d9a406"
	default:
		return "#0a9e7e"
	}
}

func worstColorInt(s domain.ImportSummary, gate string) int {
	switch {
	case s.CriticalCount > 0 || strings.EqualFold(gate, "block"):
		return 0xe0284a
	case s.HighCount > 0:
		return 0xf5871f
	case s.MediumCount > 0:
		return 0xd9a406
	default:
		return 0x0a9e7e
	}
}

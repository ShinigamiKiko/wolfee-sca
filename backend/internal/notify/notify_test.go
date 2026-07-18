package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sca-go/internal/domain"
)

func sampleReport() ScanReport {
	return ScanReport{
		ProjectName: "acme-api",
		ProjectUUID: "uuid-123",
		Gate:        "block",
		Summary: domain.ImportSummary{
			CriticalCount: 2, HighCount: 3, MediumCount: 1, LowCount: 0,
			NewFindings: 4, FixedFindings: 1, ParsedComponents: 87,
		},
		Findings: []ReportFinding{
			{ID: "CVE-2021-1111", Severity: "CRITICAL", Component: "lodash", Version: "4.17.20", New: true, KEV: true},
			{ID: "CVE-2020-2222", Severity: "HIGH", Component: "axios", Version: "0.19.0", FixedVersion: "0.21.1"},
		},
		TotalFindings: 5,
	}
}

func capture(t *testing.T, kind Kind) map[string]any {
	t.Helper()
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	wh := New(Config{URL: srv.URL, Kind: kind, BaseURL: "https://wolfee.example.com"}, nil)
	if err := wh.SendScanReport(context.Background(), sampleReport()); err != nil {
		t.Fatalf("send: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("payload not JSON: %v (%s)", err, body)
	}
	return m
}

func TestSlackPayloadShape(t *testing.T) {
	m := capture(t, KindMattermost)
	if _, ok := m["attachments"]; !ok {
		t.Fatalf("mattermost/slack payload must have attachments: %v", m)
	}
	atts := m["attachments"].([]any)
	if len(atts) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(atts))
	}
	att := atts[0].(map[string]any)
	if att["title_link"] != "https://wolfee.example.com/project/uuid-123" {
		t.Fatalf("bad title_link: %v", att["title_link"])
	}
	if att["color"] != "#e0284a" {
		t.Fatalf("bad color: %v", att["color"])
	}
	text, _ := att["text"].(string)
	if !strings.Contains(text, "CVE-2021-1111") || !strings.Contains(text, "lodash@4.17.20") {
		t.Fatalf("findings list missing from attachment text: %q", text)
	}
	if !strings.Contains(text, "…and 3 more") {
		t.Fatalf("truncation tail missing: %q", text)
	}
}

func TestDiscordPayloadShape(t *testing.T) {
	m := capture(t, KindDiscord)
	if _, ok := m["embeds"]; !ok {
		t.Fatalf("discord payload must have embeds: %v", m)
	}
	emb := m["embeds"].([]any)[0].(map[string]any)
	if emb["url"] != "https://wolfee.example.com/project/uuid-123" {
		t.Fatalf("bad embed url: %v", emb["url"])
	}
	if int(emb["color"].(float64)) != 0xe0284a {
		t.Fatalf("bad embed color: %v", emb["color"])
	}
	desc, _ := emb["description"].(string)
	if !strings.Contains(desc, "CVE-2021-1111") || !strings.Contains(desc, "🔴") {
		t.Fatalf("findings list missing from embed description: %q", desc)
	}
}

func TestOnlyActionableSuppressesCleanScan(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(200)
	}))
	defer srv.Close()

	wh := New(Config{URL: srv.URL, OnlyActionable: true}, nil)
	clean := ScanReport{ProjectName: "clean", Gate: "pass"}
	if err := wh.SendScanReport(context.Background(), clean); err != nil {
		t.Fatalf("send: %v", err)
	}
	if called {
		t.Fatalf("clean scan should have been suppressed by OnlyActionable")
	}
}

func TestNilWebhookAndEmptyURLAreNoop(t *testing.T) {
	var wh *Webhook
	if err := wh.SendScanReport(context.Background(), sampleReport()); err != nil {
		t.Fatalf("nil webhook must be a no-op, got %v", err)
	}
	wh2 := New(Config{URL: ""}, nil)
	if err := wh2.SendScanReport(context.Background(), sampleReport()); err != nil {
		t.Fatalf("empty URL must be a no-op, got %v", err)
	}
}

func TestPreviewLineHighlightsCritical(t *testing.T) {
	got := previewLine(sampleReport())
	if !strings.Contains(got, "acme-api") || !strings.Contains(got, "critical") {
		t.Fatalf("preview line missing project/critical: %q", got)
	}
}

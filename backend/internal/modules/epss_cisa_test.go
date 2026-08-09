package modules

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestGetCisaKEV_NoNetworkWhenExternalDisabled(t *testing.T) {
	t.Setenv("WOLFEE_DEPS_EXTERNAL", "false")
	t.Setenv("WOLFEE_ONLINE_OSV_DEPS", "false")

	origClient := httpClient
	defer func() { httpClient = origClient }()

	calls := 0
	httpClient = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return nil, nil
	})}

	cisaMu.Lock()
	oldSet, oldTS := cisaSet, cisaTS
	cisaSet, cisaTS = nil, time.Time{}
	cisaMu.Unlock()
	defer func() {
		cisaMu.Lock()
		cisaSet, cisaTS = oldSet, oldTS
		cisaMu.Unlock()
	}()

	_, _ = GetCisaKEV(context.Background())
	if calls != 0 {
		t.Fatalf("expected no outbound HTTP calls when external deps disabled, got %d", calls)
	}
}

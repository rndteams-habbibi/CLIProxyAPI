package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestOAuthUsagePoll_StoresSignalsAndBacksOff(t *testing.T) {
	var calls, status atomic.Int64
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer tok-1" || r.Header.Get("anthropic-beta") != "oauth-2025-04-20" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		code := int(status.Load())
		w.WriteHeader(code)
		if code == http.StatusOK {
			_, _ = w.Write([]byte(`{"five_hour":{"utilization":12,"resets_at":"2099-01-01T05:00:00Z"},"seven_day":{"utilization":34,"resets_at":"2099-01-03T00:00:00Z"}}`))
		}
	}))
	defer srv.Close()
	prevURL := oauthUsageURL
	oauthUsageURL = srv.URL
	t.Cleanup(func() { oauthUsageURL = prevURL })

	manager := NewManager(nil, NewPacedSelector(DefaultPacingConfig()), nil)
	oauth := &Auth{ID: "o1", Provider: "claude", Status: StatusActive, Metadata: map[string]any{"type": "claude", "access_token": "tok-1", "refresh_token": "r", "email": "a@b.c"}}
	apiKey := &Auth{ID: "k1", Provider: "claude", Status: StatusActive, Attributes: map[string]string{"api_key": "sk-x", "base_url": "http://phone:8317"}}
	for _, a := range []*Auth{oauth, apiKey} {
		if _, err := manager.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	if isOAuthUsagePollable(apiKey) {
		t.Fatal("api-key credentials must not be polled with OAuth")
	}
	manager.SetOAuthUsagePollInterval(5 * time.Minute)
	manager.pollDueOAuthUsage(context.Background(), false)
	if calls.Load() != 1 {
		t.Fatalf("calls = %d; want 1 (only the OAuth account)", calls.Load())
	}
	got, _ := manager.GetByID("o1")
	if got.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Utilization"] != "0.34" || got.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Utilization"] != "0.12" {
		t.Fatalf("signals = %v", got.Quota.Signals)
	}
	info := PacingStatus(got, "", time.Now(), DefaultPacingConfig())
	if !info.Known || !approx(info.Used, 0.34) {
		t.Fatalf("pacing after poll = %+v", info)
	}

	// Not due yet: no second call.
	manager.pollDueOAuthUsage(context.Background(), false)
	if calls.Load() != 1 {
		t.Fatalf("calls = %d; poll before interval must be skipped", calls.Load())
	}

	// A 429 backs off at least one interval.
	status.Store(http.StatusTooManyRequests)
	manager.RefreshOAuthUsage(context.Background())
	sts := manager.OAuthUsageStatuses()
	if len(sts) != 1 || sts[0].LastError == "" || sts[0].NextPollAt.Before(time.Now().Add(4*time.Minute)) {
		t.Fatalf("status after 429 = %+v", sts)
	}

	// Disabled interval: the loop does nothing.
	manager.SetOAuthUsagePollInterval(0)
	before := calls.Load()
	manager.pollDueOAuthUsage(context.Background(), false)
	if calls.Load() != before {
		t.Fatal("interval 0 must disable polling")
	}
}

func TestOAuthUsagePoll_SkipsExpiredToken(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer srv.Close()
	prevURL := oauthUsageURL
	oauthUsageURL = srv.URL
	t.Cleanup(func() { oauthUsageURL = prevURL })

	manager := NewManager(nil, NewPacedSelector(DefaultPacingConfig()), nil)
	expired := &Auth{ID: "o2", Provider: "claude", Status: StatusActive, Metadata: map[string]any{
		"type": "claude", "access_token": "tok-2", "refresh_token": "r", "expired": time.Now().Add(-time.Hour).Format(time.RFC3339),
	}}
	if _, err := manager.Register(context.Background(), expired); err != nil {
		t.Fatal(err)
	}
	manager.RefreshOAuthUsage(context.Background())
	if calls.Load() != 0 {
		t.Fatal("an expired token must not be sent")
	}
	if sts := manager.OAuthUsageStatuses(); len(sts) != 1 || sts[0].LastError == "" {
		t.Fatalf("status = %+v", sts)
	}
}

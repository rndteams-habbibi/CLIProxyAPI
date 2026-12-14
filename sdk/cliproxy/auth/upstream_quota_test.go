package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
)

const sampleClaudeUsage = `{"five_hour":{"utilization":46.0,"resets_at":"2026-12-09T04:00:00.276349+00:00"},` +
	`"seven_day":{"utilization":97.6,"resets_at":"2026-12-10T03:00:00.276367+00:00"},"seven_day_opus":null}`

func TestClaudeUsageToQuotaHeaders(t *testing.T) {
	t.Parallel()
	h, err := ClaudeUsageToQuotaHeaders([]byte(sampleClaudeUsage))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"Anthropic-Ratelimit-Unified-5h-Utilization": "0.46",
		"Anthropic-Ratelimit-Unified-5h-Reset":       "1796788800",
		"Anthropic-Ratelimit-Unified-5h-Status":      "allowed",
		"Anthropic-Ratelimit-Unified-7d-Utilization": "0.976",
		"Anthropic-Ratelimit-Unified-7d-Reset":       "1796871600",
		"Anthropic-Ratelimit-Unified-Status":         "allowed",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	signals := collectQuotaSignals("claude", h)
	if signals["Anthropic-Ratelimit-Unified-7d-Reset"] != "1796871600" {
		t.Fatalf("headers not accepted as claude quota signals: %v", signals)
	}
}

func TestClaudeUsageToQuotaHeaders_ExhaustedWindowIsRejected(t *testing.T) {
	t.Parallel()
	h, err := ClaudeUsageToQuotaHeaders([]byte(`{"five_hour":{"utilization":100,"resets_at":"2026-12-09T04:00:00Z"},"seven_day":{"utilization":40,"resets_at":"2026-12-12T00:00:00Z"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("Anthropic-Ratelimit-Unified-5h-Status") != "rejected" || h.Get("Anthropic-Ratelimit-Unified-Status") != "rejected" {
		t.Fatalf("exhausted 5h window not marked rejected: %v", h)
	}
	if h.Get("Anthropic-Ratelimit-Unified-Reset") != "1796788800" {
		t.Fatalf("overall reset = %q", h.Get("Anthropic-Ratelimit-Unified-Reset"))
	}
}

func TestClaudeUsageToQuotaHeaders_NoWindows(t *testing.T) {
	t.Parallel()
	if _, err := ClaudeUsageToQuotaHeaders([]byte(`{"five_hour":null,"seven_day":null}`)); err == nil {
		t.Fatal("expected error for usage without windows")
	}
}

func TestCodexUsageToQuotaHeaders(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	body := `{"plan_type":"plus","rate_limit":{"allowed":true,"limit_reached":false,` +
		`"primary_window":{"used_percent":12,"limit_window_seconds":18000,"reset_after_seconds":600},` +
		`"secondary_window":{"used_percent":55.5,"limit_window_seconds":604800,"reset_at":1800300000}}}`
	h, err := CodexUsageToQuotaHeaders([]byte(body), now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"X-Codex-Primary-Used-Percent":     "12",
		"X-Codex-Primary-Window-Minutes":   "300",
		"X-Codex-Primary-Reset-At":         "1800000600",
		"X-Codex-Secondary-Used-Percent":   "55.5",
		"X-Codex-Secondary-Window-Minutes": "10080",
		"X-Codex-Secondary-Reset-At":       "1800300000",
		"X-Codex-Plan-Type":                "plus",
		"X-Codex-Allowed":                  "true",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	a := &Auth{ID: "c", Provider: "codex", Attributes: map[string]string{}}
	a.Quota.ObserveResponseHeadersForProvider("codex", h, now)
	reset, used, known := weeklyQuotaReset(a, "", now)
	if !known || reset.Unix() != 1800300000 || used < 0.554 || used > 0.556 {
		t.Fatalf("weeklyQuotaReset = %v %v %v", reset, used, known)
	}
}

func TestCodexUsageToQuotaHeaders_WeeklyInPrimarySlot(t *testing.T) {
	t.Parallel()
	body := `{"rate_limit":{"primary_window":{"used_percent":70,"limit_window_seconds":604800,"reset_at":1800300000}}}`
	h, err := CodexUsageToQuotaHeaders([]byte(body), time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("X-Codex-Secondary-Used-Percent") != "70" || h.Get("X-Codex-Primary-Used-Percent") != "" {
		t.Fatalf("weekly window not classified by length: %v", h)
	}
}

// fakeUpstreamManagement emulates another CLIProxyAPI's management API.
func fakeUpstreamManagement(t *testing.T, key string, files string, usage func(call map[string]any) (int, string)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"bad key"}`)
			return
		}
		switch r.URL.Path {
		case "/v8/management/credentials":
			_, _ = io.WriteString(w, files)
		case "/v8/management/requests/api-call":
			calls.Add(1)
			var call map[string]any
			_ = json.NewDecoder(r.Body).Decode(&call)
			status, body := usage(call)
			out, _ := json.Marshal(map[string]any{"status_code": status, "body": body})
			_, _ = w.Write(out)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func chainedAuth(id, provider, mgmtURL, key string) *Auth {
	return &Auth{
		ID:       id,
		Provider: provider,
		Status:   StatusActive,
		Attributes: map[string]string{
			"api_key":               "sk-chain",
			"source":                "config:" + provider + "[x]",
			"base_url":              mgmtURL,
			AttributeQuotaSourceURL: mgmtURL,
			AttributeQuotaSourceKey: key,
		},
	}
}

func TestUpstreamQuotaPoller_ClaudeEndToEnd(t *testing.T) {
	files := `{"files":[{"auth_index":"aaa","provider":"claude","email":"phone@example.com","status":"active"},` +
		`{"auth_index":"zzz","provider":"codex","email":"x@example.com"}]}`
	var gotCall map[string]any
	srv, calls := fakeUpstreamManagement(t, "mgmt-secret", files, func(call map[string]any) (int, string) {
		gotCall = call
		return 200, sampleClaudeUsage
	})
	m := NewManager(nil, &SoonestResetSelector{}, nil)
	if _, err := m.Register(context.Background(), chainedAuth("claude:apikey:phone", "claude", srv.URL, "mgmt-secret")); err != nil {
		t.Fatal(err)
	}
	m.RefreshUpstreamQuotas(context.Background())

	if calls.Load() != 1 {
		t.Fatalf("api-call count = %d", calls.Load())
	}
	if gotCall["auth_index"] != "aaa" || gotCall["url"] != claudeUsageURL {
		t.Fatalf("unexpected api-call: %v", gotCall)
	}
	hdr, _ := gotCall["header"].(map[string]any)
	if hdr["Authorization"] != "Bearer $TOKEN$" || hdr["anthropic-beta"] != "oauth-2025-04-20" {
		t.Fatalf("unexpected api-call headers: %v", hdr)
	}
	a, _ := m.GetByID("claude:apikey:phone")
	if a.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Utilization"] != "0.976" {
		t.Fatalf("signals not stored: %v", a.Quota.Signals)
	}
	st := m.UpstreamQuotaStatuses()
	if len(st) != 1 || st[0].LastError != "" || st[0].UpstreamEmail != "phone@example.com" || st[0].LastSuccessAt.IsZero() {
		t.Fatalf("status = %+v", st)
	}

	// A second non-forced pass inside the interval does not poll again.
	m.pollDueUpstreamQuotas(context.Background(), false)
	if calls.Load() != 1 {
		t.Fatalf("polled again before interval: %d", calls.Load())
	}
}

func TestUpstreamQuotaPoller_CodexSendsAccountID(t *testing.T) {
	files := `{"files":[{"auth_index":"c1","provider":"codex","email":"o@example.com","id_token":{"chatgpt_account_id":"acct-123"}}]}`
	var gotCall map[string]any
	srv, _ := fakeUpstreamManagement(t, "k", files, func(call map[string]any) (int, string) {
		gotCall = call
		return 200, `{"rate_limit":{"primary_window":{"used_percent":5,"limit_window_seconds":18000,"reset_at":1800001000},"secondary_window":{"used_percent":20,"limit_window_seconds":604800,"reset_at":1800500000}}}`
	})
	m := NewManager(nil, &SoonestResetSelector{}, nil)
	if _, err := m.Register(context.Background(), chainedAuth("codex:apikey:phone", "codex", srv.URL, "k")); err != nil {
		t.Fatal(err)
	}
	m.RefreshUpstreamQuotas(context.Background())
	hdr, _ := gotCall["header"].(map[string]any)
	if gotCall["url"] != codexUsageURL || hdr["Chatgpt-Account-Id"] != "acct-123" {
		t.Fatalf("unexpected api-call: %v", gotCall)
	}
	a, _ := m.GetByID("codex:apikey:phone")
	if a.Quota.Signals["X-Codex-Secondary-Reset-At"] != "1800500000" {
		t.Fatalf("signals not stored: %v", a.Quota.Signals)
	}
}

func TestUpstreamQuotaPoller_AmbiguousAccountNeedsSelector(t *testing.T) {
	files := `{"files":[{"auth_index":"a","provider":"claude","email":"one@example.com"},{"auth_index":"b","provider":"claude","email":"two@example.com"}]}`
	var gotIndex any
	srv, calls := fakeUpstreamManagement(t, "k", files, func(call map[string]any) (int, string) {
		gotIndex = call["auth_index"]
		return 200, sampleClaudeUsage
	})
	m := NewManager(nil, &SoonestResetSelector{}, nil)
	auth := chainedAuth("claude:apikey:two", "claude", srv.URL, "k")
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	m.RefreshUpstreamQuotas(context.Background())
	if calls.Load() != 0 || !strings.Contains(m.UpstreamQuotaStatuses()[0].LastError, "set quota-source.email") {
		t.Fatalf("expected ambiguity error, got %+v", m.UpstreamQuotaStatuses())
	}

	auth.Attributes[AttributeQuotaSourceEmail] = "TWO@example.com"
	if _, err := m.Update(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	m.RefreshUpstreamQuotas(context.Background())
	if gotIndex != "b" {
		t.Fatalf("email selector picked %v", gotIndex)
	}
}

func TestUpstreamQuotaPoller_ErrorsAreReportedAndRetried(t *testing.T) {
	files := `{"files":[{"auth_index":"a","provider":"claude"}]}`
	srv, calls := fakeUpstreamManagement(t, "k", files, func(map[string]any) (int, string) {
		return 401, `{"error":"token expired"}`
	})
	m := NewManager(nil, &SoonestResetSelector{}, nil)
	if _, err := m.Register(context.Background(), chainedAuth("claude:apikey:p", "claude", srv.URL, "k")); err != nil {
		t.Fatal(err)
	}
	p := m.upstreamQuota()
	now := time.Unix(1_800_000_000, 0)
	p.now = func() time.Time { return now }
	m.pollDueUpstreamQuotas(context.Background(), false)
	st := m.UpstreamQuotaStatuses()
	if len(st) != 1 || !strings.Contains(st[0].LastError, "401") {
		t.Fatalf("status = %+v", st)
	}
	now = now.Add(time.Minute)
	m.pollDueUpstreamQuotas(context.Background(), false)
	if calls.Load() != 1 {
		t.Fatalf("retried before backoff: %d", calls.Load())
	}
	now = now.Add(2 * time.Minute)
	m.pollDueUpstreamQuotas(context.Background(), false)
	if calls.Load() != 2 {
		t.Fatalf("did not retry after backoff: %d", calls.Load())
	}
}

func TestUpstreamQuota_WeeklyCapBlocksChainedCredential(t *testing.T) {
	files := `{"files":[{"auth_index":"a","provider":"claude"}]}`
	srv, _ := fakeUpstreamManagement(t, "k", files, func(map[string]any) (int, string) {
		return 200, `{"five_hour":{"utilization":10,"resets_at":"2099-01-01T00:00:00Z"},"seven_day":{"utilization":96,"resets_at":"2099-01-03T00:00:00Z"}}`
	})
	m := NewManager(nil, &SoonestResetSelector{}, nil)
	auth := chainedAuth("claude:apikey:p", "claude", srv.URL, "k")
	auth.Metadata = map[string]any{WeeklyCapMetadataKey: 0.95}
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	a, _ := m.GetByID(auth.ID)
	if blocked, _ := weeklyCapBlock(a, "", time.Now()); blocked {
		t.Fatal("blocked before any usage was known")
	}
	m.RefreshUpstreamQuotas(context.Background())
	a, _ = m.GetByID(auth.ID)
	info := WeeklyCapStatus(a, time.Now())
	if !info.Blocked || info.Until.UTC().Format(time.RFC3339) != "2099-01-03T00:00:00Z" {
		t.Fatalf("cap status = %+v", info)
	}
}

func TestUpstreamQuotaPoller_RepollsWhenSnapshotLost(t *testing.T) {
	files := `{"files":[{"auth_index":"a","provider":"claude"}]}`
	srv, calls := fakeUpstreamManagement(t, "k", files, func(map[string]any) (int, string) { return 200, sampleClaudeUsage })
	m := NewManager(nil, &SoonestResetSelector{}, nil)
	auth := chainedAuth("claude:apikey:p", "claude", srv.URL, "k")
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	m.pollDueUpstreamQuotas(context.Background(), false)
	m.pollDueUpstreamQuotas(context.Background(), false)
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
	// Simulate a config reload that re-registers the credential without quota.
	m.mu.Lock()
	m.auths[auth.ID].Quota = QuotaState{}
	m.mu.Unlock()
	m.pollDueUpstreamQuotas(context.Background(), false)
	if calls.Load() != 2 {
		t.Fatalf("lost snapshot not re-polled: calls = %d", calls.Load())
	}
}

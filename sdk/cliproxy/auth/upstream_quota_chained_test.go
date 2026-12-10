package auth

import (
	"context"
	"testing"
)

func TestIsUpstreamUsageCall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		provider, method, url string
		want                  bool
	}{
		{"claude", "GET", "https://api.anthropic.com/api/oauth/usage", true},
		{"claude", "get", "https://api.anthropic.com/api/oauth/profile", true},
		{"claude", "GET", "https://api.anthropic.com/api/oauth/usage?cedar_ember=1&skip_spend=1", true},
		{"claude", "POST", "https://api.anthropic.com/api/oauth/usage", false},
		{"claude", "GET", "http://api.anthropic.com/api/oauth/usage", false},
		{"claude", "GET", "https://api.anthropic.com/v1/messages", false},
		{"claude", "GET", "https://evil.example/api/oauth/usage", false},
		{"claude", "GET", "https://user@api.anthropic.com/api/oauth/usage", false},
		{"claude", "GET", "https://chatgpt.com/backend-api/wham/usage", false},
		{"codex", "GET", "https://chatgpt.com/backend-api/wham/usage", true},
		{"codex", "GET", "https://api.anthropic.com/api/oauth/usage", false},
		{"gemini", "GET", "https://api.anthropic.com/api/oauth/usage", false},
	} {
		if got := IsUpstreamUsageCall(tc.provider, tc.method, tc.url); got != tc.want {
			t.Errorf("IsUpstreamUsageCall(%s, %s, %s) = %v, want %v", tc.provider, tc.method, tc.url, got, tc.want)
		}
	}
}

func TestIsChainedProxyAuth(t *testing.T) {
	t.Parallel()
	cfgKey := func(provider, base string) *Auth {
		a := &Auth{ID: "x", Provider: provider, Attributes: map[string]string{"api_key": "sk", "source": "config:" + provider + "[x]"}}
		if base != "" {
			a.Attributes["base_url"] = base
		}
		return a
	}
	if !IsChainedProxyAuth(cfgKey("claude", "http://phone.ts.net:8317")) {
		t.Fatal("config claude key with a proxy base-url should be chained")
	}
	if !IsChainedProxyAuth(cfgKey("codex", "http://127.0.0.1:18417")) {
		t.Fatal("config codex key with a proxy base-url should be chained")
	}
	for name, a := range map[string]*Auth{
		"first-party":    cfgKey("claude", "https://api.anthropic.com"),
		"openai":         cfgKey("codex", "https://api.openai.com/v1"),
		"no base-url":    cfgKey("claude", ""),
		"other provider": cfgKey("gemini", "http://phone:8317"),
		"oauth file":     {ID: "f.json", Provider: "claude", Attributes: map[string]string{"path": "/tmp/f.json"}, Metadata: map[string]any{"access_token": "t"}},
	} {
		if IsChainedProxyAuth(a) {
			t.Errorf("%s: should not be chained", name)
		}
	}
	// A quota-source marks it chained even without a base-url guess.
	withSource := cfgKey("claude", "https://api.anthropic.com")
	withSource.Attributes[AttributeQuotaSourceURL] = "http://phone:8317"
	withSource.Attributes[AttributeQuotaSourceKey] = "k"
	if !IsChainedProxyAuth(withSource) {
		t.Fatal("quota-source should mark a credential chained")
	}
}

func TestChainedProxyDisabled(t *testing.T) {
	t.Parallel()
	a := &Auth{Attributes: map[string]string{"excluded_models": "claude-opus-*,*"}}
	if !ChainedProxyDisabled(a) {
		t.Fatal(`excluded "*" means disabled`)
	}
	a.Attributes["excluded_models"] = "claude-opus-*"
	if ChainedProxyDisabled(a) {
		t.Fatal("partial exclusion is not disabled")
	}
}

func TestForwardUpstreamAPICall(t *testing.T) {
	files := `{"files":[{"auth_index":"chain-of-its-own","provider":"claude","chained":true,"email":"x@example.com"},` +
		`{"auth_index":"aaa","provider":"claude","email":"phone@example.com","status":"active"}]}`
	var gotCall map[string]any
	srv, calls := fakeUpstreamManagement(t, "mgmt-secret", files, func(call map[string]any) (int, string) {
		gotCall = call
		return 200, sampleClaudeUsage
	})
	m := NewManager(nil, &SoonestResetSelector{}, nil)
	auth := chainedAuth("claude:apikey:fwd", "claude", srv.URL, "mgmt-secret")
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	header := map[string]string{"Authorization": "Bearer $TOKEN$", "anthropic-beta": "oauth-2025-04-20"}
	resp, err := m.ForwardUpstreamAPICall(context.Background(), auth, "GET", claudeUsageURL, header)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Body != sampleClaudeUsage {
		t.Fatalf("resp = %+v", resp)
	}
	// The upstream's own chained entry is skipped; the real account is used.
	if gotCall["auth_index"] != "aaa" || gotCall["url"] != claudeUsageURL || gotCall["method"] != "GET" {
		t.Fatalf("call = %v", gotCall)
	}
	if hdr, _ := gotCall["header"].(map[string]any); hdr["Authorization"] != "Bearer $TOKEN$" {
		t.Fatalf("$TOKEN$ must reach the upstream unsubstituted: %v", hdr)
	}
	if _, err := m.ForwardUpstreamAPICall(context.Background(), auth, "POST", "https://api.anthropic.com/api/organizations/x/reset_rate_limits", nil); err == nil {
		t.Fatal("non-usage calls must be refused")
	}
	if calls.Load() != 1 {
		t.Fatalf("api-call count = %d", calls.Load())
	}
	// After a poll the cached upstream index is reused.
	m.RefreshUpstreamQuotas(context.Background())
	if st, ok := m.UpstreamQuotaStatusFor(auth.ID); !ok || st.UpstreamIndex != "aaa" {
		t.Fatalf("status = %+v %v", st, ok)
	}
}

package synthesizer

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestConfigSynthesizer_ChainedQuotaSource(t *testing.T) {
	synth := NewConfigSynthesizer()
	auths, err := synth.Synthesize(&SynthesisContext{
		Config: &config.Config{
			ClaudeKey: []config.ClaudeKey{{
				APIKey:      "sk-phone",
				BaseURL:     "http://phone.ts.net:8317",
				WeeklyCap:   0.9,
				QuotaSource: &config.UpstreamQuotaSource{ManagementKey: "mgmt", Email: "me@example.com"},
			}},
			CodexKey: []config.CodexKey{{
				APIKey:      "sk-phone",
				BaseURL:     "http://phone.ts.net:8317/v1",
				QuotaSource: &config.UpstreamQuotaSource{ManagementURL: "https://other:9000/", ManagementKey: "m2", AuthIndex: "idx"},
			}},
		},
		Now:         time.Now(),
		IDGenerator: NewStableIDGenerator(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(auths) != 2 {
		t.Fatalf("expected 2 auths, got %d", len(auths))
	}
	claude, codex := auths[0], auths[1]
	if claude.Provider != "claude" {
		claude, codex = codex, claude
	}
	if got := claude.Attributes[coreauth.AttributeQuotaSourceURL]; got != "http://phone.ts.net:8317" {
		t.Errorf("claude management url = %q", got)
	}
	if claude.Attributes[coreauth.AttributeQuotaSourceKey] != "mgmt" || claude.Attributes[coreauth.AttributeQuotaSourceEmail] != "me@example.com" {
		t.Errorf("claude quota source attrs = %v", claude.Attributes)
	}
	if claude.Metadata[coreauth.WeeklyCapMetadataKey] != 0.9 {
		t.Errorf("claude weekly cap metadata = %v", claude.Metadata)
	}
	if !coreauth.HasUpstreamQuotaSource(claude) || !coreauth.IsConfigAPIKeyAuth(claude) {
		t.Error("claude chained auth not recognized")
	}
	if got := codex.Attributes[coreauth.AttributeQuotaSourceURL]; got != "https://other:9000" {
		t.Errorf("codex management url = %q", got)
	}
	if codex.Attributes[coreauth.AttributeQuotaSourceAuthIndex] != "idx" {
		t.Errorf("codex auth index = %v", codex.Attributes)
	}
	if _, ok := codex.Metadata[coreauth.WeeklyCapMetadataKey]; ok {
		t.Error("codex weekly cap set without config")
	}
}

func TestConfigSynthesizer_QuotaSourceWithoutKeyIgnored(t *testing.T) {
	auths, err := NewConfigSynthesizer().Synthesize(&SynthesisContext{
		Config: &config.Config{ClaudeKey: []config.ClaudeKey{{
			APIKey: "k", BaseURL: "http://phone:8317", QuotaSource: &config.UpstreamQuotaSource{},
		}}},
		Now:         time.Now(),
		IDGenerator: NewStableIDGenerator(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if coreauth.HasUpstreamQuotaSource(auths[0]) {
		t.Fatal("quota source without management key must be ignored")
	}
}

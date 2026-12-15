package synthesizer

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestConfigSynthesizer_SubscriptionDates(t *testing.T) {
	auths, err := NewConfigSynthesizer().Synthesize(&SynthesisContext{
		Config: &config.Config{
			ClaudeKey: []config.ClaudeKey{{
				APIKey:               "sk-a",
				BaseURL:              "http://phone.ts.net:8317",
				SubscriptionRenewsAt: "2026-12-10",
				SubscriptionPeriod:   "Monthly",
				SubscriptionEndsAt:   "2027-01-10",
			}},
			CodexKey: []config.CodexKey{{
				APIKey:             "sk-b",
				BaseURL:            "http://phone.ts.net:8317/v1",
				SubscriptionEndsAt: "not a date",
			}},
		},
		Now:         time.Now(),
		IDGenerator: NewStableIDGenerator(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range auths {
		switch a.Provider {
		case "claude":
			if a.Metadata[coreauth.SubscriptionRenewsAtMetadataKey] != "2026-12-10" ||
				a.Metadata[coreauth.SubscriptionPeriodMetadataKey] != "monthly" ||
				a.Metadata[coreauth.SubscriptionEndsAtMetadataKey] != "2027-01-10" {
				t.Errorf("claude metadata = %v", a.Metadata)
			}
		case "codex":
			if _, ok := a.Metadata[coreauth.SubscriptionEndsAtMetadataKey]; ok {
				t.Errorf("invalid date copied: %v", a.Metadata)
			}
		}
	}
}

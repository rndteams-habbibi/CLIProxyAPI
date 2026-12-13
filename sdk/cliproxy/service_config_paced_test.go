package cliproxy

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestPacedRoutingSelector(t *testing.T) {
	for _, name := range []string{"paced", "Pacing", "staged"} {
		cfg := &config.Config{}
		cfg.Routing.Strategy = name
		if _, ok := newRoutingSelector(normalizedRoutingRuntimeState(cfg)).(*coreauth.PacedSelector); !ok {
			t.Fatalf("strategy %q did not build PacedSelector", name)
		}
	}
	cfg := &config.Config{}
	cfg.Routing.Strategy = "paced"
	cfg.Routing.SessionAffinity = true
	sel := newRoutingSelector(normalizedRoutingRuntimeState(cfg))
	if _, ok := sel.(*coreauth.SessionAffinitySelector); !ok || coreauth.UnwrapPacedSelector(sel) == nil {
		t.Fatal("session-affinity did not wrap PacedSelector")
	}
	// A rebuild for an unrelated routing change keeps the same paced selector.
	if rebuilt := newRoutingSelectorWithExisting(normalizedRoutingRuntimeState(cfg), sel); coreauth.UnwrapPacedSelector(rebuilt) != coreauth.UnwrapPacedSelector(sel) {
		t.Fatal("rebuild must reuse the live paced selector")
	}
}

func TestPacingConfigFromRouting(t *testing.T) {
	avoid := 95.0
	got := pacingConfigFromRouting(config.RoutingPacing{Curve: [][]float64{{2, 0.5}}, LandBefore: "30m", RescueWindow: "0", Avoid5hAbove: &avoid})
	if got.Curve.At(2) != 0.5 || got.Curve.At(7) != 1 || got.LandBefore != 30*time.Minute || got.RescueWindow != 0 || got.Avoid5hAbove != 0.95 {
		t.Fatalf("config = %+v", got)
	}
	bad := pacingConfigFromRouting(config.RoutingPacing{Curve: [][]float64{{3, 0.6}, {5, 0.1}}})
	if bad.Curve.At(3) != 0.6 || bad.Curve.At(5) != 0.8 {
		t.Fatalf("invalid curve must fall back to the default: %v", bad.Curve)
	}
	off := -1.0
	if got := pacingConfigFromRouting(config.RoutingPacing{Avoid5hAbove: &off}); got.Avoid5hAbove != 0 {
		t.Fatalf("negative avoid-5h-above must disable: %v", got.Avoid5hAbove)
	}
	if def := pacingConfigFromRouting(config.RoutingPacing{Landing: 1.05}); def.Avoid5hAbove != 0.9 || def.LandBefore != time.Hour || def.RescueWindow != 6*time.Hour {
		t.Fatalf("defaults = %+v", def)
	}
	if bad := pacingConfigFromRouting(config.RoutingPacing{LandBefore: "soon", RescueWindow: "-2h"}); bad.LandBefore != time.Hour || bad.RescueWindow != 6*time.Hour {
		t.Fatalf("invalid durations must keep the defaults: %+v", bad)
	}
	if long := pacingConfigFromRouting(config.RoutingPacing{LandBefore: "48h", RescueWindow: "100h"}); long.LandBefore != 24*time.Hour || long.RescueWindow != 72*time.Hour {
		t.Fatalf("durations must clamp: %+v", long)
	}
}

func TestOAuthUsagePollInterval(t *testing.T) {
	cfg := &config.Config{}
	if oauthUsagePollInterval(cfg) != 0 {
		t.Fatal("polling must be off by default outside the paced strategy")
	}
	cfg.Routing.Strategy = "paced"
	if oauthUsagePollInterval(cfg) != 5*time.Minute {
		t.Fatal("paced strategy must poll every 5m by default")
	}
	for raw, want := range map[string]time.Duration{"0": 0, "off": 0, "10m": 10 * time.Minute, "5s": time.Minute, "junk": 0} {
		cfg.Routing.Pacing.PollOAuthUsage = raw
		if got := oauthUsagePollInterval(cfg); got != want {
			t.Errorf("poll-oauth-usage %q = %v; want %v", raw, got, want)
		}
	}
	cfg.Routing.Strategy = "soonest-reset"
	cfg.Routing.Pacing.PollOAuthUsage = "5m"
	if oauthUsagePollInterval(cfg) != 5*time.Minute {
		t.Fatal("explicit polling must work with any strategy")
	}
}

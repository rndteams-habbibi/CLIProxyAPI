package cliproxy

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestSoonestResetRoutingSelector(t *testing.T) {
	for _, name := range []string{"soonest-reset", "reset-first", "SR"} {
		cfg := &config.Config{}
		cfg.Routing.Strategy = name
		if _, ok := newRoutingSelector(normalizedRoutingRuntimeState(cfg)).(*coreauth.SoonestResetSelector); !ok {
			t.Fatalf("strategy %q did not build SoonestResetSelector", name)
		}
	}
	cfg := &config.Config{}
	cfg.Routing.Strategy = "soonest-reset"
	cfg.Routing.SessionAffinity = true
	if _, ok := newRoutingSelector(normalizedRoutingRuntimeState(cfg)).(*coreauth.SessionAffinitySelector); !ok {
		t.Fatal("session-affinity did not wrap SoonestResetSelector")
	}
}

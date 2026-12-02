package auth

import (
	"context"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func cappedClaudeAuth(id string, reset time.Time, util string, capValue any) *Auth {
	a := claudeAuthWithReset(id, reset, util)
	if capValue != nil {
		a.Metadata = map[string]any{WeeklyCapMetadataKey: capValue}
	}
	return a
}

func TestAuthWeeklyCap_Parsing(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  any
		want float64
		ok   bool
	}{
		{0.95, 0.95, true},
		{95.0, 0.95, true},
		{"95%", 0.95, true},
		{" 0.9 ", 0.9, true},
		{1.0, 0, false},   // 100% = no cap
		{100.0, 0, false}, // 100% = no cap
		{0.0, 0, false},
		{-5.0, 0, false},
		{"abc", 0, false},
		{true, 0, false},
	}
	for _, tc := range cases {
		got, ok := authWeeklyCap(&Auth{Metadata: map[string]any{WeeklyCapMetadataKey: tc.raw}})
		if ok != tc.ok || (ok && (got < tc.want-1e-9 || got > tc.want+1e-9)) {
			t.Errorf("authWeeklyCap(%v) = %v, %v; want %v, %v", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
	if _, ok := authWeeklyCap(&Auth{}); ok {
		t.Error("auth without metadata must have no cap")
	}
}

func TestWeeklyCap_BlocksAtCapUntilReset(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	reset := now.Add(30 * time.Hour)

	below := cappedClaudeAuth("below", reset, "0.94", 0.95)
	if blocked, _, _ := isAuthBlockedForModel(below, "", now); blocked {
		t.Fatal("94% used with a 95% cap must stay available")
	}
	at := cappedClaudeAuth("at", reset, "0.95", 0.95)
	blocked, reason, next := isAuthBlockedForModel(at, "", now)
	if !blocked || reason != blockReasonCooldown || !next.Equal(reset) {
		t.Fatalf("95%% used = blocked %v reason %v next %v; want cooldown until %v", blocked, reason, next, reset)
	}
	if !isAuthBlockedByQuotaOrAuthForModel(at, "", now) {
		t.Fatal("capped credential must count as quota-blocked so bound sessions rebind")
	}
	// Uncapped credential at the same usage is untouched.
	if blocked, _, _ := isAuthBlockedForModel(cappedClaudeAuth("free", reset, "0.99", nil), "", now); blocked {
		t.Fatal("credential without weekly_cap must not be blocked")
	}
	// After the weekly window resets the block lifts without a new observation.
	if blocked, _, _ := isAuthBlockedForModel(at, "", reset.Add(time.Minute)); blocked {
		t.Fatal("cap must lift once the observed weekly window resets")
	}
}

func TestWeeklyCap_UnknownUsageIsNotBlocked(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	a := cappedClaudeAuth("fresh", time.Time{}, "", 0.95)
	if blocked, _, _ := isAuthBlockedForModel(a, "", now); blocked {
		t.Fatal("capped credential with no quota snapshot yet must be usable (one request reveals usage)")
	}
}

func TestWeeklyCap_SoonestResetSkipsCappedCredential(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	auths := []*Auth{
		cappedClaudeAuth("soonest-but-capped", now.Add(5*time.Hour), "0.96", 0.95),
		claudeAuthWithReset("next", now.Add(40*time.Hour), "0.3"),
	}
	got, err := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, auths)
	if err != nil || got == nil || got.ID != "next" {
		t.Fatalf("Pick() = %v, %v; want next", got, err)
	}
}

func TestWeeklyCap_AllCappedReturnsCooldownError(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	auths := []*Auth{cappedClaudeAuth("only", now.Add(5*time.Hour), "0.97", 0.95)}
	got, err := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, auths)
	if err == nil || got != nil {
		t.Fatalf("Pick() = %v, %v; want an error when every credential is capped", got, err)
	}
}

func TestWeeklyCap_ManagerRebindsBoundSession(t *testing.T) {
	now := time.Now()
	capped := cappedClaudeAuth("cap-a", now.Add(10*time.Hour), "0.50", 0.95)
	capped.Status = StatusActive
	other := claudeAuthWithReset("cap-b", now.Add(90*time.Hour), "0.10")
	other.Status = StatusActive
	for _, a := range []*Auth{capped, other} {
		registry.GetGlobalRegistry().RegisterClient(a.ID, a.Provider, []*registry.ModelInfo{{ID: "claude-cap-test"}})
		id := a.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}

	manager := NewManager(nil, NewSessionAffinitySelector(&SoonestResetSelector{}), nil)
	manager.RegisterExecutor(&refreshMockExecutor{id: "claude"})
	for _, a := range []*Auth{capped, other} {
		if _, err := manager.Register(context.Background(), a); err != nil {
			t.Fatalf("Register(%s): %v", a.ID, err)
		}
	}
	opts := func() cliproxyexecutor.Options {
		return cliproxyexecutor.Options{Headers: map[string][]string{"X-Claude-Code-Session-Id": {"cap-sess"}}}
	}
	first, _, err := manager.pickNext(context.Background(), "claude", "claude-cap-test", opts(), nil)
	if err != nil || first == nil || first.ID != "cap-a" {
		t.Fatalf("first pick = %v, %v; want cap-a (soonest reset, under cap)", first, err)
	}

	// cap-a's next response reports 96% weekly usage: over its 95% cap.
	updated := first.Clone()
	updated.Quota.Signals = map[string]string{
		"Anthropic-Ratelimit-Unified-7d-Reset":       capped.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Reset"],
		"Anthropic-Ratelimit-Unified-7d-Utilization": "0.96",
	}
	updated.Quota.ObservedAt = time.Now()
	if _, err := manager.Update(context.Background(), updated); err != nil {
		t.Fatalf("Update: %v", err)
	}

	again, _, err := manager.pickNext(context.Background(), "claude", "claude-cap-test", opts(), nil)
	if err != nil || again == nil || again.ID != "cap-b" {
		t.Fatalf("pick after cap = %v, %v; want the bound session moved to cap-b", again, err)
	}
}

func TestWeeklyCap_RaisingOrRemovingCapUnblocksImmediately(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	a := cappedClaudeAuth("r", now.Add(30*time.Hour), "0.96", 0.95)
	if blocked, _, _ := isAuthBlockedForModel(a, "", now); !blocked {
		t.Fatal("96% used must be blocked by a 95% cap")
	}
	a.Metadata[WeeklyCapMetadataKey] = 0.98
	if blocked, _, _ := isAuthBlockedForModel(a, "", now); blocked {
		t.Fatal("raising the cap to 98% must make the credential usable again at once")
	}
	a.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Utilization"] = "0.98"
	if blocked, _, _ := isAuthBlockedForModel(a, "", now); !blocked {
		t.Fatal("reaching the new 98% cap must block again")
	}
	delete(a.Metadata, WeeklyCapMetadataKey)
	if blocked, _, _ := isAuthBlockedForModel(a, "", now); blocked {
		t.Fatal("removing the cap must allow use up to Anthropic's own limit")
	}
}

func TestWeeklyCapStatus(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	reset := now.Add(30 * time.Hour)
	info := WeeklyCapStatus(cappedClaudeAuth("s", reset, "0.97", 95.0), now)
	if info.Cap != 0.95 || !info.Blocked || !info.Until.Equal(reset) || !info.UsedKnown || info.Used != 0.97 {
		t.Fatalf("WeeklyCapStatus = %+v", info)
	}
	if info := WeeklyCapStatus(cappedClaudeAuth("n", reset, "0.97", nil), now); info.Cap != 0 || info.Blocked {
		t.Fatalf("no cap: %+v", info)
	}
}

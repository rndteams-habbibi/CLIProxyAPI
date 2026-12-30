package auth

import (
	"context"
	"strconv"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func claudeAuthWithReset(id string, reset time.Time, util string) *Auth {
	a := &Auth{ID: id, Provider: "claude", Attributes: map[string]string{}}
	if !reset.IsZero() {
		a.Quota.Signals = map[string]string{
			"Anthropic-Ratelimit-Unified-7d-Reset":       strconv.FormatInt(reset.Unix(), 10),
			"Anthropic-Ratelimit-Unified-7d-Utilization": util,
		}
		// Observed at the start of the weekly window, so never in the future: since
		// v8.1.36 Manager.Update keeps the newest snapshot and would drop a later one.
		a.Quota.ObservedAt = reset.Add(-7 * 24 * time.Hour)
	}
	return a
}

func TestSoonestResetSelector_PicksEarliestWeeklyReset(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	auths := []*Auth{
		claudeAuthWithReset("a", now.Add(96*time.Hour), "0.2"),
		claudeAuthWithReset("b", now.Add(20*time.Hour), "0.6"),
		claudeAuthWithReset("c", now.Add(50*time.Hour), "0.1"),
	}
	got, err := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, auths)
	if err != nil || got == nil || got.ID != "b" {
		t.Fatalf("Pick() = %v, %v; want b", got, err)
	}
}

func TestSoonestResetSelector_ProbesUnknownFirst(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	auths := []*Auth{
		claudeAuthWithReset("a", now.Add(2*time.Hour), "0.9"),
		claudeAuthWithReset("z-new", time.Time{}, ""),
	}
	got, _ := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, auths)
	if got == nil || got.ID != "z-new" {
		t.Fatalf("Pick() = %v; want z-new (unknown reset is probed once)", got)
	}
}

func TestSoonestResetSelector_RolledOverWindowGoesToBack(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	auths := []*Auth{
		claudeAuthWithReset("reset-already", now.Add(-time.Hour), "0.99"), // next reset ~ now+167h
		claudeAuthWithReset("in-3-days", now.Add(72*time.Hour), "0.4"),
	}
	got, _ := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, auths)
	if got == nil || got.ID != "in-3-days" {
		t.Fatalf("Pick() = %v; want in-3-days", got)
	}
}

func TestSoonestResetSelector_SkipsCoolingDownCredential(t *testing.T) {
	t.Parallel()
	now := time.Now()
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	exhausted := claudeAuthWithReset("soonest-but-exhausted", now.Add(5*time.Hour), "1.0")
	exhausted.Unavailable = true
	exhausted.NextRetryAfter = now.Add(5 * time.Hour)
	exhausted.Quota.Exceeded = true
	exhausted.Quota.NextRecoverAt = now.Add(5 * time.Hour)
	auths := []*Auth{exhausted, claudeAuthWithReset("next", now.Add(30*time.Hour), "0.3")}
	got, err := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, auths)
	if err != nil || got == nil || got.ID != "next" {
		t.Fatalf("Pick() = %v, %v; want next", got, err)
	}
}

func TestSoonestResetSelector_CodexSecondaryWindow(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	mk := func(id string, after time.Duration) *Auth {
		return &Auth{ID: id, Provider: "codex", Quota: QuotaState{
			ObservedAt: now,
			Signals: map[string]string{
				"X-Codex-Secondary-Reset-After-Seconds": strconv.Itoa(int(after.Seconds())),
				"X-Codex-Secondary-Used-Percent":        "40",
			},
		}}
	}
	got, _ := sel.Pick(context.Background(), "codex", "", cliproxyexecutor.Options{}, []*Auth{mk("late", 100*time.Hour), mk("early", 10*time.Hour)})
	if got == nil || got.ID != "early" {
		t.Fatalf("Pick() = %v; want early", got)
	}
}

func TestSoonestResetSelector_TieBreaksOnUsageThenID(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := &SoonestResetSelector{now: func() time.Time { return now }}
	reset := now.Add(24 * time.Hour)
	got, _ := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, []*Auth{
		claudeAuthWithReset("a", reset, "0.1"),
		claudeAuthWithReset("b", reset, "0.7"),
	})
	if got == nil || got.ID != "b" {
		t.Fatalf("Pick() = %v; want b (more used wins a tie)", got)
	}
}

func TestSoonestResetSelector_WrappedBySessionAffinityKeepsBinding(t *testing.T) {
	t.Parallel()
	now := time.Now()
	inner := &SoonestResetSelector{now: func() time.Time { return now }}
	sel := NewSessionAffinitySelector(inner)
	a := claudeAuthWithReset("a", now.Add(10*time.Hour), "0.5")
	b := claudeAuthWithReset("b", now.Add(90*time.Hour), "0.1")
	headers := map[string][]string{"X-Claude-Code-Session-Id": {"sess-1"}}
	opts := cliproxyexecutor.Options{Headers: headers}
	first, err := sel.Pick(context.Background(), "claude", "m", opts, []*Auth{a, b})
	if err != nil || first == nil || first.ID != "a" {
		t.Fatalf("first Pick() = %v, %v; want a", first, err)
	}
	// "b" now resets sooner, but the session must stay on "a".
	b2 := claudeAuthWithReset("b", now.Add(1*time.Hour), "0.1")
	again, err := sel.Pick(context.Background(), "claude", "m", cliproxyexecutor.Options{Headers: headers}, []*Auth{a, b2})
	if err != nil || again == nil || again.ID != "a" {
		t.Fatalf("bound Pick() = %v, %v; want a", again, err)
	}
	// A new session goes to the new soonest-reset credential.
	other, _ := sel.Pick(context.Background(), "claude", "m", cliproxyexecutor.Options{Headers: map[string][]string{"X-Claude-Code-Session-Id": {"sess-2"}}}, []*Auth{a, b2})
	if other == nil || other.ID != "b" {
		t.Fatalf("new session Pick() = %v; want b", other)
	}
}

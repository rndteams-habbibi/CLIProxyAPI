package auth

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func approx(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

// pacedAuth builds a Claude credential `day` days into its weekly window with
// `used` weekly utilization.
func pacedAuth(id string, now time.Time, day, used float64) *Auth {
	reset := now.Add(time.Duration((7 - day) * 24 * float64(time.Hour)))
	return claudeAuthWithReset(id, reset, strconv.FormatFloat(used, 'f', -1, 64))
}

func TestPacingCurve_DefaultInterpolation(t *testing.T) {
	t.Parallel()
	c := DefaultPacingCurve()
	for _, tc := range []struct{ day, want float64 }{
		{-1, 0}, {0, 0}, {1.5, 0.3}, {3, 0.6}, {5, 0.8}, {7, 1}, {9, 1},
	} {
		if got := c.At(tc.day); !approx(got, tc.want) {
			t.Errorf("At(%v) = %v; want %v", tc.day, got, tc.want)
		}
	}
}

func TestParsePacingCurve_Shapes(t *testing.T) {
	t.Parallel()
	var fromJSON any
	if err := json.Unmarshal([]byte(`[[0,0],[2,50],[7,100]]`), &fromJSON); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]any{
		"json any, percents": fromJSON,
		"float pairs":        [][]float64{{0, 0}, {2, 0.5}, {7, 1}},
		"json string":        `[[2,0.5]]`,
		"string values":      []any{[]any{"2", "50%"}},
		"json.Number":        []any{[]any{json.Number("2"), json.Number("0.5")}},
	} {
		c, err := ParsePacingCurve(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !approx(c.At(2), 0.5) || !approx(c.At(0), 0) || !approx(c.At(7), 1) {
			t.Errorf("%s: curve %v; want 0d:0 2d:0.5 7d:1", name, c)
		}
	}
}

func TestParsePacingCurve_Rejects(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]any{
		"decreasing":   [][]float64{{0, 0}, {3, 0.6}, {5, 0.4}},
		"day past 7":   [][]float64{{8, 1}},
		"negative":     [][]float64{{2, -0.1}},
		"duplicate":    [][]float64{{2, 0.3}, {2, 0.4}},
		"bad shape":    []any{[]any{1.0, 2.0, 3.0}},
		"not a list":   42,
		"empty":        []any{},
		"bad json":     "[[1,",
		"non numeric":  []any{[]any{"x", 0.5}},
		"over 110 pct": [][]float64{{3, 120}},
	} {
		if _, err := ParsePacingCurve(raw); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPacingStatus_Basics(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	cfg := DefaultPacingConfig()

	fresh := PacingStatus(pacedAuth("a", now, 1, 0.01), "", now, cfg)
	if !fresh.Known || !approx(fresh.ElapsedDays, 1) || !approx(fresh.Allowance, 0.2) || !approx(fresh.Behind, 0.19) {
		t.Fatalf("day 1: %+v", fresh)
	}

	capped := pacedAuth("b", now, 6, 0.90)
	capped.Metadata = map[string]any{WeeklyCapMetadataKey: 0.95}
	info := PacingStatus(capped, "", now, cfg)
	if !approx(info.Cap, 0.95) || !approx(info.Planned, 0.9) || !approx(info.Allowance, 0.855) || info.Behind >= 0 {
		t.Fatalf("capped day 6: %+v", info)
	}

	// A passed reset means a fresh window: used 0, about a week left.
	rolled := claudeAuthWithReset("c", now.Add(-time.Hour), "0.99")
	info = PacingStatus(rolled, "", now, cfg)
	if !info.Known || info.Used != 0 || info.ElapsedDays > 0.05 {
		t.Fatalf("rolled window: %+v", info)
	}

	override := pacedAuth("d", now, 2, 0.1)
	override.Metadata = map[string]any{PacingCurveMetadataKey: []any{[]any{2.0, 0.5}}}
	info = PacingStatus(override, "", now, cfg)
	if !info.CurveOverride || !approx(info.Planned, 0.5) {
		t.Fatalf("override: %+v", info)
	}

	if info := PacingStatus(claudeAuthWithReset("e", time.Time{}, ""), "", now, cfg); info.Known {
		t.Fatalf("no signals must be unknown: %+v", info)
	}
}

func TestPacingStatus_FiveHour(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	a := pacedAuth("a", now, 2, 0.1)
	a.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Utilization"] = "0.95"
	a.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Reset"] = strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	if info := PacingStatus(a, "", now, DefaultPacingConfig()); !info.FiveHourKnown || !approx(info.FiveHour, 0.95) {
		t.Fatalf("5h: %+v", info)
	}
	a.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Reset"] = strconv.FormatInt(now.Add(-time.Minute).Unix(), 10)
	if info := PacingStatus(a, "", now, DefaultPacingConfig()); info.FiveHour != 0 {
		t.Fatalf("expired 5h window must read as empty: %+v", info)
	}
}

func pick(t *testing.T, sel Selector, auths ...*Auth) string {
	t.Helper()
	got, err := sel.Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, auths)
	if err != nil || got == nil {
		t.Fatalf("Pick() = %v, %v", got, err)
	}
	return got.ID
}

func TestPacedSelector_FurthestBehindWins(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	// Live-like snapshot: allowance 20.8%/68.4%/77.6%.
	got := pick(t, sel,
		pacedAuth("gmail", now, 1.04, 0.01),
		pacedAuth("moonlit", now, 4.12, 0.25),
		pacedAuth("slatewind", now, 4.91, 0.57),
	)
	if got != "moonlit" {
		t.Fatalf("got %s; want moonlit (most behind plan)", got)
	}
}

func TestPacedSelector_UnusedAccountCatchesUp(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	// Day 2 and untouched: 40% behind beats an account on plan mid-week.
	if got := pick(t, sel, pacedAuth("on-plan", now, 4, 0.69), pacedAuth("untouched", now, 2, 0)); got != "untouched" {
		t.Fatalf("got %s; want untouched", got)
	}
}

func TestPacedSelector_AllAheadPicksLeastAhead(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	// Day 1 allowance 20%: a is 40 ahead, b is 10 ahead.
	if got := pick(t, sel, pacedAuth("a", now, 1, 0.6), pacedAuth("b", now, 1, 0.3)); got != "b" {
		t.Fatalf("got %s; want b (least ahead, never refused)", got)
	}
}

func TestPacedSelector_UnknownBetweenUnderAndAhead(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	unknown := claudeAuthWithReset("unknown", time.Time{}, "")
	if got := pick(t, sel, pacedAuth("ahead", now, 1, 0.5), unknown); got != "unknown" {
		t.Fatalf("got %s; want unknown before an ahead-of-plan account", got)
	}
	if got := pick(t, sel, pacedAuth("under", now, 3, 0.1), unknown); got != "under" {
		t.Fatalf("got %s; want under-plan before unknown", got)
	}
}

func TestPacedSelector_FiveHourNearlyFullDemoted(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	hot := pacedAuth("hot", now, 4, 0.1) // far behind but its 5h window is full
	hot.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Utilization"] = "0.93"
	hot.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Reset"] = strconv.FormatInt(now.Add(2*time.Hour).Unix(), 10)
	if got := pick(t, sel, hot, pacedAuth("ahead", now, 1, 0.5)); got != "ahead" {
		t.Fatalf("got %s; want ahead (hot account's 5h window is nearly full)", got)
	}
	if got := pick(t, sel, hot); got != "hot" {
		t.Fatalf("got %s; a lone hot account must still be used", got)
	}
}

func TestPacedSelector_TieGoesToSoonerReset(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(PacingConfig{Curve: PacingCurve{{0, 0}, {7, 1}}})
	sel.now = func() time.Time { return now }
	// Both exactly 0.1 behind: day 3.5 used .4 vs day 5.6 used .7.
	if got := pick(t, sel, pacedAuth("early", now, 3.5, 0.4), pacedAuth("late", now, 5.6, 0.7)); got != "late" {
		t.Fatalf("got %s; want late (resets sooner)", got)
	}
}

func TestPacedSelector_LandingFavoursLeftoversNearReset(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	plain := NewPacedSelector(DefaultPacingConfig())
	plain.now = func() time.Time { return now }
	landing := NewPacedSelector(PacingConfig{Landing: 1.1})
	landing.now = func() time.Time { return now }
	near := pacedAuth("near-reset", now, 6.9, 0.96) // 0.99 planned → 3 behind
	mid := pacedAuth("mid-week", now, 4, 0.66)      // 0.70 planned → 4 behind
	if got := pick(t, plain, near, mid); got != "mid-week" {
		t.Fatalf("plain: got %s; want mid-week", got)
	}
	if got := pick(t, landing, near, mid); got != "near-reset" {
		t.Fatalf("landing: got %s; want near-reset", got)
	}
}

func TestPacedSelector_HardCapStillBlocks(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	capped := pacedAuth("capped", now, 6.2, 0.95)
	capped.Metadata = map[string]any{WeeklyCapMetadataKey: 0.95}
	if got := pick(t, sel, capped, pacedAuth("ahead", now, 1, 0.9)); got != "ahead" {
		t.Fatalf("got %s; a weekly_cap-blocked account must never be picked", got)
	}
}

// The core promise: an established conversation stays on its account after the
// account passes its plan; only new conversations go elsewhere.
func TestPacedSelector_SessionAffinityKeepsBindingPastPlan(t *testing.T) {
	t.Parallel()
	now := time.Now()
	inner := NewPacedSelector(DefaultPacingConfig())
	inner.now = func() time.Time { return now }
	sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: inner, RebindOn: SessionAffinityRebindOnQuota})
	sess := func(id string) cliproxyexecutor.Options {
		return cliproxyexecutor.Options{Headers: map[string][]string{"X-Claude-Code-Session-Id": {id}}}
	}
	a := pacedAuth("a", now, 4, 0.30) // 40 behind
	b := pacedAuth("b", now, 4, 0.60) // 10 behind
	first, err := sel.Pick(context.Background(), "claude", "m", sess("s1"), []*Auth{a, b})
	if err != nil || first == nil || first.ID != "a" {
		t.Fatalf("first pick = %v, %v; want a", first, err)
	}
	// The long session pushes a well past its plan.
	a2 := pacedAuth("a", now, 4, 0.85)
	again, err := sel.Pick(context.Background(), "claude", "m", sess("s1"), []*Auth{a2, b})
	if err != nil || again == nil || again.ID != "a" {
		t.Fatalf("bound pick = %v, %v; want a (session stays past plan)", again, err)
	}
	other, err := sel.Pick(context.Background(), "claude", "m", sess("s2"), []*Auth{a2, b})
	if err != nil || other == nil || other.ID != "b" {
		t.Fatalf("new session pick = %v, %v; want b", other, err)
	}
}

func TestPacedSelector_ManagerRebindsBoundSessionAtHardCap(t *testing.T) {
	now := time.Now()
	a := pacedAuth("pace-a", now, 4, 0.30)
	a.Metadata = map[string]any{WeeklyCapMetadataKey: 0.95}
	a.Status = StatusActive
	b := pacedAuth("pace-b", now, 4, 0.60)
	b.Status = StatusActive
	for _, x := range []*Auth{a, b} {
		registry.GetGlobalRegistry().RegisterClient(x.ID, x.Provider, []*registry.ModelInfo{{ID: "claude-pace-test"}})
		id := x.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}
	manager := NewManager(nil, NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: NewPacedSelector(DefaultPacingConfig()), RebindOn: SessionAffinityRebindOnQuota}), nil)
	manager.RegisterExecutor(&refreshMockExecutor{id: "claude"})
	for _, x := range []*Auth{a, b} {
		if _, err := manager.Register(context.Background(), x); err != nil {
			t.Fatalf("Register(%s): %v", x.ID, err)
		}
	}
	opts := func() cliproxyexecutor.Options {
		return cliproxyexecutor.Options{Headers: map[string][]string{"X-Claude-Code-Session-Id": {"pace-sess"}}}
	}
	setUsed := func(auth *Auth, used string) {
		t.Helper()
		updated := auth.Clone()
		updated.Quota.Signals = map[string]string{
			"Anthropic-Ratelimit-Unified-7d-Reset":       a.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Reset"],
			"Anthropic-Ratelimit-Unified-7d-Utilization": used,
		}
		updated.Quota.ObservedAt = time.Now()
		if _, err := manager.Update(context.Background(), updated); err != nil {
			t.Fatalf("Update: %v", err)
		}
	}
	first, _, err := manager.pickNext(context.Background(), "claude", "claude-pace-test", opts(), nil)
	if err != nil || first == nil || first.ID != "pace-a" {
		t.Fatalf("first pick = %v, %v; want pace-a", first, err)
	}
	setUsed(first, "0.90") // past plan (70%), under the 95% cap
	again, _, err := manager.pickNext(context.Background(), "claude", "claude-pace-test", opts(), nil)
	if err != nil || again == nil || again.ID != "pace-a" {
		t.Fatalf("past-plan pick = %v, %v; want pace-a (stays)", again, err)
	}
	setUsed(again, "0.96") // over the hard cap
	moved, _, err := manager.pickNext(context.Background(), "claude", "claude-pace-test", opts(), nil)
	if err != nil || moved == nil || moved.ID != "pace-b" {
		t.Fatalf("over-cap pick = %v, %v; want pace-b", moved, err)
	}
}

func TestUnwrapPacedSelector(t *testing.T) {
	t.Parallel()
	inner := NewPacedSelector(DefaultPacingConfig())
	if UnwrapPacedSelector(inner) != inner || UnwrapPacedSelector(NewSessionAffinitySelector(inner)) != inner {
		t.Fatal("UnwrapPacedSelector must find the paced selector")
	}
	if UnwrapPacedSelector(&SoonestResetSelector{}) != nil {
		t.Fatal("non-paced selector must unwrap to nil")
	}
}

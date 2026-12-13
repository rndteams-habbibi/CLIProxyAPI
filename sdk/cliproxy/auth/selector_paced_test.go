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
		t.Fatalf("got %s; want moonlit (highest required rate)", got)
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
	if got := pick(t, sel, pacedAuth("at-target", now, 1, 1.0), unknown); got != "unknown" {
		t.Fatalf("got %s; want unknown before an account at its target", got)
	}
	// Ahead of the curve but with quota left still has something to spend.
	if got := pick(t, sel, pacedAuth("ahead", now, 1, 0.5), unknown); got != "ahead" {
		t.Fatalf("got %s; want an account with quota to spend before unknown", got)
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

// The live 2026-12-13 snapshot that motivated the required-rate ranking: an
// account 3h from its reset with 16% left must outrank accounts days from
// theirs that are a few points further behind the curve.
func TestPacedSelector_NearResetLeftoversWin(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	hours := func(id string, h, used float64) *Auth {
		return claudeAuthWithReset(id, now.Add(time.Duration(h*float64(time.Hour))), strconv.FormatFloat(used, 'f', -1, 64))
	}
	moonlit := hours("moonlit", 22, 0.64)
	moonlit.Metadata = map[string]any{WeeklyCapMetadataKey: 0.98}
	auths := []*Auth{
		hours("shumko", 96, 0.38),
		hours("rndteams", 140, 0),
		moonlit,
		hours("slatewind", 3.1, 0.84),
	}
	ranked := RankPaced(auths, "", now, sel.Config())
	if ranked[0].Auth.ID != "slatewind" {
		for _, r := range ranked {
			t.Logf("%s group=%d rate=%.4f%%/h left=%.1fh", r.Auth.ID, r.Group, r.Score*100, r.Info.HoursLeft)
		}
		t.Fatalf("first = %s; want slatewind (16%% left, 3h to reset)", ranked[0].Auth.ID)
	}
	// 16% over ~2.1h to the landing point (reset − 1h).
	if got := ranked[0].Info.NeedRate * 100; got < 7 || got > 8.5 {
		t.Fatalf("slatewind rate = %.2f%%/h; want ~7.6", got)
	}
}

// Required rate follows the curve's shape: early in the week, an untouched
// account needs more per hour than the same remaining quota late in the week
// would on a flat curve, and an account that ran ahead needs less.
func TestPacingStatus_NeedRate(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	cfg := PacingConfig{LandBefore: 0}
	// Day 0, untouched, default curve: the next 24h carry 20% of the week.
	fresh := PacingStatus(pacedAuth("fresh", now, 0, 0), "", now, cfg)
	if got := fresh.NeedRate * 24; !approx(got, 0.2) {
		t.Fatalf("day 0 next-24h need = %v; want 0.2", got)
	}
	// Day 5 on plan (80% used): 20% left over 48h, linear stretch -> 10%/24h.
	onPlan := PacingStatus(pacedAuth("on", now, 5, 0.8), "", now, cfg)
	if got := onPlan.NeedRate * 24; !approx(got, 0.1) {
		t.Fatalf("day 5 on plan next-24h need = %v; want 0.1", got)
	}
	// Day 5, behind (50% used): 50% left over 48h -> 25%/24h.
	behind := PacingStatus(pacedAuth("behind", now, 5, 0.5), "", now, cfg)
	if got := behind.NeedRate * 24; !approx(got, 0.25) {
		t.Fatalf("day 5 behind next-24h need = %v; want 0.25", got)
	}
	// Day 5, at its cap: nothing more to spend.
	done := PacingStatus(pacedAuth("done", now, 5, 1), "", now, cfg)
	if done.Remaining > 0 || done.NeedRate > 0 {
		t.Fatalf("at cap: %+v", done)
	}
	// Last 10h: everything left is due before the landing point.
	last := PacingStatus(pacedAuth("last", now, 7-10.0/24, 0.9), "", now, cfg)
	if !approx(last.NeedRate, 0.01) || !approx(last.HoursLeft, 10) {
		t.Fatalf("last 10h: rate %v hours %v; want 0.01, 10", last.NeedRate, last.HoursLeft)
	}
	// Land-before shortens the time left by the margin.
	margin := PacingStatus(pacedAuth("last", now, 7-10.0/24, 0.9), "", now, PacingConfig{LandBefore: 2 * time.Hour})
	if !approx(margin.HoursLeft, 8) || !approx(margin.NeedRate, 0.1/8) {
		t.Fatalf("land-before 2h: hours %v rate %v; want 8, 0.0125", margin.HoursLeft, margin.NeedRate)
	}
	// A weekly cap lowers the target.
	capped := pacedAuth("capped", now, 5, 0.5)
	capped.Metadata = map[string]any{WeeklyCapMetadataKey: 0.7}
	if info := PacingStatus(capped, "", now, cfg); !approx(info.Target, 0.7) || !approx(info.NeedRate*24, 0.1) {
		t.Fatalf("capped: target %v next-24h %v; want 0.7, 0.1", info.Target, info.NeedRate*24)
	}
}

// Self-correction: as an account takes conversations its remaining quota and
// required rate drop, so new conversations move to the next account.
func TestPacedSelector_RateFallsAsAccountIsUsed(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	if got := pick(t, sel, pacedAuth("a", now, 4, 0.40), pacedAuth("b", now, 4, 0.55)); got != "a" {
		t.Fatalf("got %s; want a", got)
	}
	if got := pick(t, sel, pacedAuth("a", now, 4, 0.60), pacedAuth("b", now, 4, 0.55)); got != "b" {
		t.Fatalf("got %s; want b once a has caught up", got)
	}
}

// Rescue: a running conversation moves to an account near its reset with
// quota left, but only when that account needs it clearly faster.
func TestPacedSelector_RescueTarget(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	sel := NewPacedSelector(DefaultPacingConfig())
	sel.now = func() time.Time { return now }
	inHours := func(id string, h, used float64) *Auth {
		return claudeAuthWithReset(id, now.Add(time.Duration(h*float64(time.Hour))), strconv.FormatFloat(used, 'f', -1, 64))
	}
	bound := inHours("bound", 96, 0.38)
	near := inHours("near", 3, 0.84)
	if got := sel.PacedRescueTarget(bound, "", []*Auth{bound, near}); got == nil || got.ID != "near" {
		t.Fatalf("rescue = %v; want near", got)
	}
	// Outside the rescue window: no move.
	far := inHours("far", 8, 0.5)
	if got := sel.PacedRescueTarget(bound, "", []*Auth{bound, far}); got != nil {
		t.Fatalf("rescue = %s; want none (8h > 6h window)", got.ID)
	}
	// Bound account itself near its reset: keep it busy.
	boundNear := inHours("bound-near", 4, 0.5)
	if got := sel.PacedRescueTarget(boundNear, "", []*Auth{boundNear, near}); got != nil {
		t.Fatalf("rescue = %s; want none (bound is landing too)", got.ID)
	}
	// Near-reset account with only a sliver left vs a bound account far behind.
	sliver := inHours("sliver", 5, 0.985)
	behind := inHours("behind", 30, 0.2)
	if got := sel.PacedRescueTarget(behind, "", []*Auth{behind, sliver}); got != nil {
		t.Fatalf("rescue = %s; want none (bound needs it faster)", got.ID)
	}
	// 5h window nearly full: no rescue onto it.
	hot := inHours("hot", 3, 0.6)
	hot.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Utilization"] = "0.95"
	hot.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Reset"] = strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	if got := sel.PacedRescueTarget(bound, "", []*Auth{bound, hot}); got != nil {
		t.Fatalf("rescue = %s; want none (5h nearly full)", got.ID)
	}
	// Disabled.
	off := NewPacedSelector(PacingConfig{RescueWindow: 0})
	off.now = sel.now
	off.SetConfig(PacingConfig{})
	cfg := off.Config()
	cfg.RescueWindow = 0
	off.cfg.Store(&cfg)
	if got := off.PacedRescueTarget(bound, "", []*Auth{bound, near}); got != nil {
		t.Fatalf("rescue = %s; want none (rescue window off)", got.ID)
	}
}

// End to end through session affinity: the bound conversation moves to the
// near-reset account and then stays there.
func TestPacedSelector_SessionAffinityRescueMovesAndSticks(t *testing.T) {
	t.Parallel()
	now := time.Now()
	inner := NewPacedSelector(DefaultPacingConfig())
	inner.now = func() time.Time { return now }
	sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: inner, RebindOn: SessionAffinityRebindOnQuota})
	sess := cliproxyexecutor.Options{Headers: map[string][]string{"X-Claude-Code-Session-Id": {"r1"}}}
	inHours := func(id string, h, used float64) *Auth {
		return claudeAuthWithReset(id, now.Add(time.Duration(h*float64(time.Hour))), strconv.FormatFloat(used, 'f', -1, 64))
	}
	a := inHours("a", 96, 0.10)
	b := inHours("b", 30, 0.80)
	first, err := sel.Pick(context.Background(), "claude", "m", sess, []*Auth{a, b})
	if err != nil || first == nil || first.ID != "a" {
		t.Fatalf("first = %v, %v; want a", first, err)
	}
	// b is now 3h from its reset with 15% left.
	b2 := inHours("b", 3, 0.85)
	moved, err := sel.Pick(context.Background(), "claude", "m", sess, []*Auth{a, b2})
	if err != nil || moved == nil || moved.ID != "b" {
		t.Fatalf("rescue pick = %v, %v; want b", moved, err)
	}
	again, err := sel.Pick(context.Background(), "claude", "m", sess, []*Auth{a, b2})
	if err != nil || again == nil || again.ID != "b" {
		t.Fatalf("after rescue = %v, %v; want b (sticks)", again, err)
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

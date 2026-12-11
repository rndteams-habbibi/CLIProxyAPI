package auth

import (
	"math"
	"strings"
	"time"
)

// PacingConfig is the global pacing configuration (routing.pacing).
type PacingConfig struct {
	// Curve is the default plan; per-credential "pacing_curve" overrides it.
	Curve PacingCurve
	// Landing scales the curve's final point for ranking only (1.0..1.10), so a
	// credential with quota left close to its reset outranks one mid-week. The
	// hard weekly_cap still applies.
	Landing float64
	// Avoid5hAbove moves credentials whose 5h window is at least this full
	// (0..1) behind every other credential for new sessions. 0 disables it.
	Avoid5hAbove float64
}

// DefaultPacingConfig returns the defaults used when routing.pacing is unset.
func DefaultPacingConfig() PacingConfig {
	return PacingConfig{Curve: DefaultPacingCurve(), Landing: 1.0, Avoid5hAbove: 0.90}
}

// Normalized fills defaults and clamps out-of-range values.
func (c PacingConfig) Normalized() PacingConfig {
	if len(c.Curve) == 0 {
		c.Curve = DefaultPacingCurve()
	}
	if c.Landing <= 0 || math.IsNaN(c.Landing) {
		c.Landing = 1.0
	}
	c.Landing = math.Min(math.Max(c.Landing, 1.0), 1.10)
	if c.Avoid5hAbove < 0 || math.IsNaN(c.Avoid5hAbove) {
		c.Avoid5hAbove = 0
	}
	if c.Avoid5hAbove > 1 {
		c.Avoid5hAbove /= 100
	}
	return c
}

// PacingInfo is one credential's position against its weekly plan.
type PacingInfo struct {
	// Known is false until a weekly reset and utilization have been observed.
	Known bool
	// Reset is the next weekly reset; WindowStart is Reset minus seven days.
	Reset       time.Time
	WindowStart time.Time
	// ElapsedDays is how far into its own weekly window the credential is (0..7).
	ElapsedDays float64
	// Cap is the weekly_cap fraction (1 without a cap).
	Cap float64
	// Planned is the curve fraction at ElapsedDays (0..1, of Cap).
	Planned float64
	// Allowance is Cap × Planned: how much of the whole weekly quota may be used by now.
	Allowance float64
	// Used is the last observed weekly utilization (0..1).
	Used float64
	// Behind is Allowance − Used: positive = under plan, negative = ahead of plan.
	Behind float64
	// FiveHour is the last observed 5h utilization (0..1) when FiveHourKnown.
	FiveHour      float64
	FiveHourKnown bool
	// Curve is the curve applied to this credential; CurveOverride reports a
	// per-credential pacing_curve.
	Curve         PacingCurve
	CurveOverride bool
}

// PacingStatus computes auth's position against its weekly plan.
func PacingStatus(auth *Auth, model string, now time.Time, cfg PacingConfig) PacingInfo {
	cfg = cfg.Normalized()
	info := PacingInfo{Cap: 1, Curve: cfg.Curve}
	if auth == nil {
		return info
	}
	if override, ok := authPacingCurve(auth); ok {
		info.Curve, info.CurveOverride = override, true
	}
	if capValue, ok := authWeeklyCap(auth); ok {
		info.Cap = capValue
	}
	info.FiveHour, info.FiveHourKnown = fiveHourUtilization(auth, model, now)
	reset, used, known := weeklyQuotaReset(auth, model, now)
	if !known {
		return info
	}
	info.Known = true
	info.Reset = reset
	info.WindowStart = reset.Add(-soonestResetWeeklyWindow)
	elapsed := now.Sub(info.WindowStart).Hours() / 24
	info.ElapsedDays = math.Min(math.Max(elapsed, 0), pacingWeekDays)
	info.Planned = info.Curve.At(info.ElapsedDays)
	info.Allowance = info.Cap * info.Planned
	info.Used = used
	info.Behind = info.Allowance - used
	return info
}

// rankBehind is Behind with the landing boost applied to the curve's final
// stretch: the planned fraction is scaled by up to Landing as the reset nears.
func (p PacingInfo) rankBehind(landing float64) float64 {
	if !p.Known || landing <= 1 || len(p.Curve) < 2 {
		return p.Behind
	}
	prev := p.Curve[len(p.Curve)-2]
	if p.ElapsedDays <= prev.Day {
		return p.Behind
	}
	progress := (p.ElapsedDays - prev.Day) / (pacingWeekDays - prev.Day)
	boost := 1 + (landing-1)*math.Min(math.Max(progress, 0), 1)
	return p.Cap*p.Planned*boost - p.Used
}

// fiveHourUtilization returns the observed 5h (Codex: primary) window usage.
// A window whose reset has passed counts as empty.
func fiveHourUtilization(auth *Auth, model string, now time.Time) (float64, bool) {
	q := latestQuotaSnapshot(auth, model)
	if len(q.Signals) == 0 {
		return 0, false
	}
	var (
		raw, resetRaw string
		scale         float64
	)
	switch strings.ToLower(strings.TrimSpace(executorKeyFromAuth(auth))) {
	case "claude":
		raw, resetRaw, scale = q.Signals["Anthropic-Ratelimit-Unified-5h-Utilization"], q.Signals["Anthropic-Ratelimit-Unified-5h-Reset"], 1
	case "codex":
		raw, resetRaw, scale = q.Signals["X-Codex-Primary-Used-Percent"], q.Signals["X-Codex-Primary-Reset-At"], 100
	default:
		return 0, false
	}
	if strings.TrimSpace(raw) == "" {
		return 0, false
	}
	if reset, ok := parseQuotaUnixTime(resetRaw); ok && !reset.After(now) {
		return 0, true
	}
	return parseQuotaFraction(raw, scale), true
}

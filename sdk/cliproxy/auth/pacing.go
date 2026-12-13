package auth

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// PacingConfig is the global pacing configuration (routing.pacing).
type PacingConfig struct {
	// Curve is the default plan shape; per-credential "pacing_curve" overrides it.
	Curve PacingCurve
	// LandBefore is how long before its weekly reset a credential should reach
	// its target (weekly_cap × the curve's end). The margin keeps a late usage
	// poll or a full 5h window from leaving quota unused at the reset.
	LandBefore time.Duration
	// RescueWindow lets running conversations move onto a credential that is
	// within this long of its weekly reset and still has quota to spend, when it
	// needs usage clearly faster than the conversation's own credential.
	// 0 disables it.
	RescueWindow time.Duration
	// Avoid5hAbove moves credentials whose 5h window is at least this full
	// (0..1) behind every other credential for new sessions. 0 disables it.
	Avoid5hAbove float64
}

const (
	// pacingRateHorizon is how far ahead the required rate is measured.
	pacingRateHorizon = 24 * time.Hour
	// pacingMinHoursLeft floors the time left, so a credential past its
	// landing point but before its reset still gets a large, finite rate.
	pacingMinHoursLeft = 0.25
	// pacingRescueFactor: a running conversation moves to a rescue credential
	// only when that credential needs at least this many times the rate of the
	// conversation's own credential.
	pacingRescueFactor = 1.5
	// DefaultPacingLandBefore and DefaultPacingRescueWindow are the defaults.
	DefaultPacingLandBefore   = time.Hour
	DefaultPacingRescueWindow = 6 * time.Hour
	maxPacingLandBefore       = 24 * time.Hour
	maxPacingRescueWindow     = 72 * time.Hour
)

// DefaultPacingConfig returns the defaults used when routing.pacing is unset.
func DefaultPacingConfig() PacingConfig {
	return PacingConfig{Curve: DefaultPacingCurve(), LandBefore: DefaultPacingLandBefore, RescueWindow: DefaultPacingRescueWindow, Avoid5hAbove: 0.90}
}

// Normalized fills defaults and clamps out-of-range values.
func (c PacingConfig) Normalized() PacingConfig {
	if len(c.Curve) == 0 {
		c.Curve = DefaultPacingCurve()
	}
	c.LandBefore = min(max(c.LandBefore, 0), maxPacingLandBefore)
	c.RescueWindow = min(max(c.RescueWindow, 0), maxPacingRescueWindow)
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
	// Allowance is Cap × Planned: what the curve alone would have used by now.
	Allowance float64
	// Used is the last observed weekly utilization (0..1).
	Used float64
	// Behind is Allowance − Used: positive = under the curve.
	Behind float64
	// Target is the usage to reach by the landing point (Cap × curve end);
	// Remaining is Target − Used.
	Target    float64
	Remaining float64
	// HoursLeft is the time until the landing point (reset − LandBefore),
	// floored at a quarter hour while the reset is still ahead.
	HoursLeft float64
	// HoursToReset is the time until the weekly reset itself.
	HoursToReset float64
	// NeedRate ranks credentials: the weekly fraction per hour the credential
	// must use over the next min(24h, HoursLeft) to land on Target, when what
	// is left is spread from now to the landing point along the curve's shape.
	// Negative once Target is passed.
	NeedRate float64
	// InRescueWindow: within RescueWindow of the reset with quota left.
	InRescueWindow bool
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
	info.planAhead(now, cfg)
	return info
}

// planAhead re-plans the rest of the week from the usage observed now. What is
// left (Remaining) is spread from now to the landing point following the
// curve's shape, so the early-week front-loading is kept; NeedRate is the part
// due over the next min(24h, time left), per hour. The plan never looks back:
// a credential that fell behind is not chased against an old target, and one
// that ran ahead simply needs less from here on.
func (p *PacingInfo) planAhead(now time.Time, cfg PacingConfig) {
	end := p.Curve.At(pacingWeekDays)
	p.Target = p.Cap * end
	p.Remaining = p.Target - p.Used
	p.HoursToReset = p.Reset.Sub(now).Hours()
	window := soonestResetWeeklyWindow - cfg.LandBefore
	landing := p.WindowStart.Add(window)
	p.HoursLeft = math.Max(landing.Sub(now).Hours(), pacingMinHoursLeft)
	p.InRescueWindow = cfg.RescueWindow > 0 && p.Remaining > 0 && p.HoursToReset > 0 && p.HoursToReset <= cfg.RescueWindow.Hours()
	if p.Remaining <= 0 {
		p.NeedRate = p.Remaining / p.HoursLeft
		return
	}
	horizon := math.Min(pacingRateHorizon.Hours(), p.HoursLeft)
	if horizon >= p.HoursLeft {
		p.NeedRate = p.Remaining / p.HoursLeft
		return
	}
	// Curve position on the week compressed to end at the landing point.
	day := func(t time.Time) float64 {
		d := pacingWeekDays * t.Sub(p.WindowStart).Hours() / window.Hours()
		return math.Min(math.Max(d, 0), pacingWeekDays)
	}
	dNow := day(now)
	dNext := day(now.Add(time.Duration(horizon * float64(time.Hour))))
	share := horizon / p.HoursLeft // a flat rest of the curve: spread evenly
	if rest := end - p.Curve.At(dNow); rest > 1e-9 {
		share = (p.Curve.At(dNext) - p.Curve.At(dNow)) / rest
	}
	p.NeedRate = p.Remaining * share / horizon
}

// NeedRatePerHourPct is NeedRate in percentage points of the weekly quota per hour.
func (p PacingInfo) NeedRatePerHourPct() float64 { return p.NeedRate * 100 }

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

// ParsePacingDuration reads a land-before / rescue-window value such as "1h",
// "90m" or "0". set is false for an empty value (keep the default); "0", "off"
// and "false" mean zero. Negative or malformed values return an error.
func ParsePacingDuration(raw string) (d time.Duration, set bool, err error) {
	raw = strings.TrimSpace(raw)
	switch strings.ToLower(raw) {
	case "":
		return 0, false, nil
	case "0", "off", "false":
		return 0, true, nil
	}
	d, err = time.ParseDuration(raw)
	if err != nil {
		return 0, false, err
	}
	if d < 0 {
		return 0, false, errors.New("must not be negative")
	}
	return d, true, nil
}

// FormatPacingDuration renders d compactly ("1h", "90m", "0") for config and API.
func FormatPacingDuration(d time.Duration) string {
	switch {
	case d <= 0:
		return "0"
	case d%time.Hour == 0:
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	case d%time.Minute == 0:
		return strconv.FormatInt(int64(d/time.Minute), 10) + "m"
	default:
		return d.String()
	}
}

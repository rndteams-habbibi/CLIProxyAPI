package auth

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// WeeklyCapMetadataKey is the auth-file key that caps how much of a credential's
// weekly quota the proxy may spend, e.g. "weekly_cap": 0.95 (or 95).
//
// Once the last observed weekly utilization reaches the cap, the credential is
// treated like a quota cooldown until its weekly window resets: new sessions
// skip it and bound sessions rebind elsewhere. Utilization comes from the
// passive quota snapshot each upstream response leaves on the credential
// (Claude: Anthropic-Ratelimit-Unified-7d-*, Codex: X-Codex-Secondary-*), so the
// cap can be overshot by the request that crosses it, but not by more.
const WeeklyCapMetadataKey = "weekly_cap"

// authWeeklyCap returns the configured cap as a fraction in (0, 1).
// A missing, invalid or >= 100% cap means no cap.
func authWeeklyCap(auth *Auth) (float64, bool) {
	if auth == nil || len(auth.Metadata) == 0 {
		return 0, false
	}
	raw, ok := auth.Metadata[WeeklyCapMetadataKey]
	if !ok || raw == nil {
		return 0, false
	}
	var v float64
	switch value := raw.(type) {
	case float64:
		v = value
	case float32:
		v = float64(value)
	case int:
		v = float64(value)
	case int64:
		v = float64(value)
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "%")), 64)
		if err != nil {
			return 0, false
		}
		v = parsed
	default:
		return 0, false
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0, false
	}
	if v > 1 {
		v /= 100 // percent form: 95 -> 0.95
	}
	if v >= 1 {
		return 0, false
	}
	return v, true
}

// weeklyCapBlock reports whether auth has reached its configured weekly cap, and
// until when. The block lifts on its own once the observed weekly window resets.
func weeklyCapBlock(auth *Auth, model string, now time.Time) (bool, time.Time) {
	limit, ok := authWeeklyCap(auth)
	if !ok {
		return false, time.Time{}
	}
	reset, used, known := weeklyQuotaReset(auth, model, now)
	if !known || used < limit {
		return false, time.Time{}
	}
	return true, reset
}

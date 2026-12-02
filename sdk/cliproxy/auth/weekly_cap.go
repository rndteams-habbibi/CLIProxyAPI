package auth

import (
	"encoding/json"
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
	case json.Number: // values written through the management API
		parsed, err := value.Float64()
		if err != nil {
			return 0, false
		}
		v = parsed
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

// WeeklyCapInfo describes a credential's weekly cap for the management API.
type WeeklyCapInfo struct {
	// Cap is the configured cap as a fraction (0.95); zero when no cap is set.
	Cap float64
	// Used is the last observed weekly utilization (0..1); valid when UsedKnown.
	Used      float64
	UsedKnown bool
	// Blocked reports that the cap currently keeps the credential out of rotation
	// until Until (the observed weekly reset).
	Blocked bool
	Until   time.Time
}

// WeeklyCapStatus reports the configured cap and whether it is blocking auth now.
func WeeklyCapStatus(auth *Auth, now time.Time) WeeklyCapInfo {
	var info WeeklyCapInfo
	if auth == nil {
		return info
	}
	info.Cap, _ = authWeeklyCap(auth)
	_, used, known := weeklyQuotaReset(auth, "", now)
	info.Used, info.UsedKnown = used, known
	info.Blocked, info.Until = weeklyCapBlock(auth, "", now)
	return info
}

// NormalizeWeeklyCapValue validates a weekly_cap value written through the
// management API. It accepts a fraction (0.95) or a percentage (95, "95%") and
// returns the fraction to store. remove is true for null, 0, or >= 100%, which
// all mean "no cap".
func NormalizeWeeklyCapValue(raw any) (value float64, remove bool, ok bool) {
	if raw == nil {
		return 0, true, true
	}
	if n, isNumber := raw.(json.Number); isNumber {
		f, err := n.Float64()
		if err != nil {
			return 0, false, false
		}
		raw = f
	}
	switch v := raw.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return 0, false, false
		}
		if v == 0 {
			return 0, true, true
		}
	case string:
	default:
		return 0, false, false
	}
	limit, has := authWeeklyCap(&Auth{Metadata: map[string]any{WeeklyCapMetadataKey: raw}})
	if !has {
		// Parsed but means "no cap" (>= 100%), or unparsable.
		if str, isString := raw.(string); isString {
			if _, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(str), "%")), 64); err != nil {
				return 0, false, false
			}
		}
		return 0, true, true
	}
	return math.Round(limit*10000) / 10000, false, true
}

package auth

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Subscription dates (fork). Neither Claude nor Codex exposes a reliable
// renewal date for every account, so these are entered by hand per credential:
//
//	"subscription_renews_at": "2026-12-13"   any renewal (charge) date
//	"subscription_period":    "monthly"      monthly (default), yearly or none
//	"subscription_ends_at":   "2027-01-10"   the subscription stops on this date
//
// Config api-keys entries (chained proxies) use the same keys with dashes. The
// renewal date rolls forward by the period, so a date entered once stays
// current. Codex credentials fall back to the ID token's
// chatgpt_subscription_active_until when nothing is set by hand. Display only:
// routing ignores these fields.
const (
	SubscriptionRenewsAtMetadataKey = "subscription_renews_at"
	SubscriptionPeriodMetadataKey   = "subscription_period"
	SubscriptionEndsAtMetadataKey   = "subscription_ends_at"

	SubscriptionPeriodMonthly = "monthly"
	SubscriptionPeriodYearly  = "yearly"
	SubscriptionPeriodNone    = "none"

	subscriptionRenewingSoon = 3 * 24 * time.Hour
	subscriptionEndingSoon   = 7 * 24 * time.Hour
)

// IsSubscriptionMetadataKey reports whether key is one of the subscription fields.
func IsSubscriptionMetadataKey(key string) bool {
	switch key {
	case SubscriptionRenewsAtMetadataKey, SubscriptionPeriodMetadataKey, SubscriptionEndsAtMetadataKey:
		return true
	}
	return false
}

// SubscriptionInfo is the computed subscription state of one credential.
type SubscriptionInfo struct {
	RenewsAt    string // as entered (YYYY-MM-DD or RFC3339)
	Period      string
	EndsAt      string // as entered
	NextRenewal time.Time
	EndsAtTime  time.Time
	// Status: ok, renewing_soon, ending, ending_soon, ended, lapsed, unknown.
	Status string
	// Source: manual or codex_token.
	Source string
}

// Known reports whether any date is available.
func (s SubscriptionInfo) Known() bool { return s.Source != "" }

// NormalizeSubscriptionDate validates a date value from a PATCH or config and
// returns its canonical text: YYYY-MM-DD for dates, RFC3339 for timestamps.
// nil or "" means remove (remove=true).
func NormalizeSubscriptionDate(raw any) (value string, remove bool, err error) {
	switch v := raw.(type) {
	case nil:
		return "", true, nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", true, nil
		}
		if d, errDate := time.Parse("2006-01-02", s); errDate == nil {
			return d.Format("2006-01-02"), false, nil
		}
		if ts, errTS := time.Parse(time.RFC3339, s); errTS == nil {
			return ts.Format(time.RFC3339), false, nil
		}
		return "", false, fmt.Errorf("%q is not a date (use YYYY-MM-DD)", s)
	default:
		return "", false, fmt.Errorf("date must be a string like 2026-12-31 or null")
	}
}

// NormalizeSubscriptionPeriod validates a period; nil or "" means remove.
func NormalizeSubscriptionPeriod(raw any) (value string, remove bool, err error) {
	if raw == nil {
		return "", true, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("subscription_period must be monthly, yearly or none")
	}
	switch p := strings.ToLower(strings.TrimSpace(s)); p {
	case "":
		return "", true, nil
	case SubscriptionPeriodMonthly, SubscriptionPeriodYearly, SubscriptionPeriodNone:
		return p, false, nil
	case "month", "1m":
		return SubscriptionPeriodMonthly, false, nil
	case "year", "annual", "annually", "12m":
		return SubscriptionPeriodYearly, false, nil
	case "once", "one-off", "oneoff":
		return SubscriptionPeriodNone, false, nil
	}
	return "", false, fmt.Errorf("subscription_period must be monthly, yearly or none")
}

// parseSubscriptionTime reads a stored date. Date-only values mean midnight
// in loc (the proxy's local time zone).
func parseSubscriptionTime(raw any, loc *time.Location) (time.Time, bool) {
	if loc == nil {
		loc = time.Local
	}
	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return time.Time{}, false
		}
		if d, err := time.ParseInLocation("2006-01-02", s, loc); err == nil {
			return d, true
		}
		if ts, err := time.Parse(time.RFC3339, s); err == nil {
			return ts, true
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil && n > 0 {
			return time.Unix(int64(n), 0), true
		}
	case json.Number:
		if n, err := v.Float64(); err == nil && n > 0 {
			return time.Unix(int64(n), 0), true
		}
	case float64:
		if v > 0 {
			return time.Unix(int64(v), 0), true
		}
	case int64:
		if v > 0 {
			return time.Unix(v, 0), true
		}
	case int:
		if v > 0 {
			return time.Unix(int64(v), 0), true
		}
	case time.Time:
		return v, !v.IsZero()
	}
	return time.Time{}, false
}

// addMonthsClamped adds n months keeping the anchor's day of month, clamped to
// the last day of a shorter month (Jan 31 -> Feb 28 -> Mar 31).
func addMonthsClamped(anchor time.Time, n int) time.Time {
	y, m, d := anchor.Date()
	first := time.Date(y, m+time.Month(n), 1, anchor.Hour(), anchor.Minute(), anchor.Second(), anchor.Nanosecond(), anchor.Location())
	last := first.AddDate(0, 1, -1).Day()
	if d > last {
		d = last
	}
	return time.Date(first.Year(), first.Month(), d, anchor.Hour(), anchor.Minute(), anchor.Second(), anchor.Nanosecond(), anchor.Location())
}

// NextSubscriptionRenewal returns the first renewal at or after now, counting
// from anchor every period. For period none it returns anchor unchanged.
func NextSubscriptionRenewal(anchor time.Time, period string, now time.Time) time.Time {
	step := 0
	switch period {
	case SubscriptionPeriodNone:
		return anchor
	case SubscriptionPeriodYearly:
		step = 12
	default:
		step = 1
	}
	if !anchor.Before(now) {
		return anchor
	}
	// Jump close first, then step, always from the anchor so days don't drift.
	months := (now.Year()-anchor.Year())*12 + int(now.Month()) - int(anchor.Month())
	k := months / step
	if k < 0 {
		k = 0
	}
	for {
		next := addMonthsClamped(anchor, k*step)
		if !next.Before(now) {
			return next
		}
		k++
	}
}

func metadataString(a *Auth, key string) string {
	if a == nil || a.Metadata == nil {
		return ""
	}
	switch v := a.Metadata[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// codexTokenActiveUntil reads chatgpt_subscription_active_until from a Codex
// credential's ID token claims, if present.
func codexTokenActiveUntil(a *Auth) (time.Time, bool) {
	if a == nil || !strings.EqualFold(strings.TrimSpace(a.Provider), "codex") || a.Metadata == nil {
		return time.Time{}, false
	}
	token, _ := a.Metadata["id_token"].(string)
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return time.Time{}, false
	}
	payload, err := decodeJWTSegment(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Auth struct {
			ActiveUntil any `json:"chatgpt_subscription_active_until"`
		} `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return time.Time{}, false
	}
	return parseSubscriptionTime(claims.Auth.ActiveUntil, time.UTC)
}

// SubscriptionStatus computes the subscription state of a credential at now.
// Manual fields win over the Codex token.
func SubscriptionStatus(a *Auth, now time.Time, loc *time.Location) SubscriptionInfo {
	info := SubscriptionInfo{
		RenewsAt: metadataString(a, SubscriptionRenewsAtMetadataKey),
		EndsAt:   metadataString(a, SubscriptionEndsAtMetadataKey),
		Period:   metadataString(a, SubscriptionPeriodMetadataKey),
	}
	if p, remove, err := NormalizeSubscriptionPeriod(info.Period); err != nil || remove {
		info.Period = SubscriptionPeriodMonthly
	} else {
		info.Period = p
	}
	anchor, hasRenew := parseSubscriptionTime(info.RenewsAt, loc)
	end, hasEnd := parseSubscriptionTime(info.EndsAt, loc)
	// A date without a time covers the whole day: it renews "today" and has
	// not ended until the day is over.
	if loc == nil {
		loc = time.Local
	}
	y, m, d := now.In(loc).Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, loc)
	renewRef, endRef := now, now
	if isDateOnly(info.RenewsAt) {
		renewRef = today
	}
	if isDateOnly(info.EndsAt) {
		endRef = today.Add(-time.Nanosecond) // ended once the end day is over
	}
	if hasRenew || hasEnd {
		info.Source = "manual"
	} else if until, ok := codexTokenActiveUntil(a); ok {
		// ChatGPT's "active until" is the end of the paid period: the next
		// renewal for a running plan. One-off, since the token is refreshed.
		info.Source = "codex_token"
		info.Period = SubscriptionPeriodNone
		info.RenewsAt = until.UTC().Format(time.RFC3339)
		anchor, hasRenew = until, true
	} else {
		info.Status = "unknown"
		return info
	}
	if hasEnd {
		info.EndsAtTime = end
	}
	if hasRenew {
		next := NextSubscriptionRenewal(anchor, info.Period, renewRef)
		if !next.Before(renewRef) && (!hasEnd || next.Before(end)) {
			info.NextRenewal = next
		}
	}
	switch {
	case hasEnd && !end.After(endRef):
		info.Status = "ended"
	case hasEnd && end.Sub(now) <= subscriptionEndingSoon:
		info.Status = "ending_soon"
	case hasEnd:
		info.Status = "ending"
	case !info.NextRenewal.IsZero() && info.NextRenewal.Sub(now) <= subscriptionRenewingSoon:
		info.Status = "renewing_soon"
	case !info.NextRenewal.IsZero():
		info.Status = "ok"
	default:
		// One-off date in the past and no end date: the paid period is over
		// unless it was renewed.
		info.Status = "lapsed"
	}
	return info
}

func isDateOnly(s string) bool {
	_, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	return err == nil
}

func decodeJWTSegment(segment string) ([]byte, error) {
	segment = strings.TrimRight(segment, "=")
	return base64.RawURLEncoding.DecodeString(segment)
}

package auth

import (
	"context"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// SoonestResetSelector picks the available credential whose weekly quota window
// resets soonest. Quota left in a window when it resets is lost, so spending the
// credential that resets next first wastes the least of the pool.
//
// The reset time comes from the passive quota snapshot each upstream response
// leaves on the credential (QuotaState.Signals):
//   - Claude: Anthropic-Ratelimit-Unified-7d-Reset (+ -7d-Utilization)
//   - Codex:  X-Codex-Secondary-Reset-At / -Reset-After-Seconds (+ -Used-Percent)
//
// Ordering: credentials with no known reset first (one request reveals it), then
// earliest reset, then the more-used credential, then ID for determinism.
// Cooldown, disabled and priority filtering are the shared availability rules,
// so an exhausted credential drops out and the next-soonest takes over.
//
// Combine with routing.session-affinity so an existing conversation keeps its
// credential (and prompt cache); this selector only decides where new
// conversations and failovers go.
type SoonestResetSelector struct {
	// now is a test hook; nil means time.Now.
	now func() time.Time
}

const soonestResetWeeklyWindow = 7 * 24 * time.Hour

// Pick implements Selector.
func (s *SoonestResetSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	_ = opts
	now := time.Now()
	if s != nil && s.now != nil {
		now = s.now()
	}
	available, err := getSelectorAvailableAuths(ctx, auths, provider, model, now)
	if err != nil {
		return nil, err
	}
	available = preferCodexWebsocketAuths(ctx, provider, available)
	if len(available) == 1 {
		return available[0], nil
	}
	ranked := make([]soonestResetRank, 0, len(available))
	for _, candidate := range available {
		reset, used, known := weeklyQuotaReset(candidate, model, now)
		ranked = append(ranked, soonestResetRank{auth: candidate, reset: reset, used: used, known: known})
	}
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].less(ranked[j]) })
	return ranked[0].auth, nil
}

type soonestResetRank struct {
	auth  *Auth
	reset time.Time
	used  float64
	known bool
}

func (a soonestResetRank) less(b soonestResetRank) bool {
	if a.known != b.known {
		return !a.known // probe unknown credentials first
	}
	if a.known && !a.reset.Equal(b.reset) {
		return a.reset.Before(b.reset)
	}
	if a.used != b.used {
		return a.used > b.used
	}
	return a.auth.ID < b.auth.ID
}

// weeklyQuotaReset returns the next weekly reset time and used fraction (0..1)
// recorded for auth, and whether a reset time is known.
func weeklyQuotaReset(auth *Auth, model string, now time.Time) (time.Time, float64, bool) {
	if auth == nil {
		return time.Time{}, 0, false
	}
	q := latestQuotaSnapshot(auth, model)
	if len(q.Signals) == 0 {
		return time.Time{}, 0, false
	}
	var (
		reset time.Time
		used  float64
		ok    bool
	)
	switch strings.ToLower(strings.TrimSpace(executorKeyFromAuth(auth))) {
	case "claude":
		reset, ok = parseQuotaUnixTime(q.Signals["Anthropic-Ratelimit-Unified-7d-Reset"])
		used = parseQuotaFraction(q.Signals["Anthropic-Ratelimit-Unified-7d-Utilization"], 1)
	case "codex":
		reset, ok = parseQuotaUnixTime(q.Signals["X-Codex-Secondary-Reset-At"])
		if !ok && !q.ObservedAt.IsZero() {
			if secs, err := strconv.ParseFloat(strings.TrimSpace(q.Signals["X-Codex-Secondary-Reset-After-Seconds"]), 64); err == nil && secs >= 0 {
				reset, ok = q.ObservedAt.Add(time.Duration(secs*float64(time.Second))), true
			}
		}
		used = parseQuotaFraction(q.Signals["X-Codex-Secondary-Used-Percent"], 100)
	}
	if !ok {
		return time.Time{}, 0, false
	}
	if !reset.After(now) {
		// The observed window already rolled over: the credential is fresh and its
		// next reset is a whole window later, so it now belongs at the back.
		periods := now.Sub(reset)/soonestResetWeeklyWindow + 1
		reset = reset.Add(periods * soonestResetWeeklyWindow)
		used = 0
	}
	return reset, used, true
}

// latestQuotaSnapshot prefers the credential-level snapshot, falling back to the
// requested model's state and then the newest model state carrying signals.
func latestQuotaSnapshot(auth *Auth, model string) QuotaState {
	if len(auth.Quota.Signals) > 0 {
		return auth.Quota
	}
	if st := existingModelState(auth, model); st != nil && len(st.Quota.Signals) > 0 {
		return st.Quota
	}
	var best QuotaState
	for _, st := range auth.ModelStates {
		if st == nil || len(st.Quota.Signals) == 0 {
			continue
		}
		if len(best.Signals) == 0 || st.Quota.ObservedAt.After(best.ObservedAt) {
			best = st.Quota
		}
	}
	return best
}

func parseQuotaUnixTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil && secs > 0 && !math.IsInf(secs, 0) {
		whole := int64(secs)
		return time.Unix(whole, int64((secs-float64(whole))*1e9)), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func parseQuotaFraction(raw string, scale float64) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%")), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v / scale
}

package management

import (
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// GetPacing reports paced routing: the active strategy and curve, and every
// Claude/Codex credential ranked the way the next new session would be placed.
//
//	GET   /v8/management/credentials/pacing          current state
//	POST  /v8/management/credentials/pacing/refresh  read OAuth + chained usage now, then report
//	PATCH /v8/management/credentials/pacing/config   edit routing.strategy / routing.pacing
func (h *Handler) GetPacing(c *gin.Context) {
	c.JSON(http.StatusOK, h.pacingPayload(c.Query("provider")))
}

// RefreshPacing polls every usage source now and returns the new state.
func (h *Handler) RefreshPacing(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "auth manager unavailable"})
		return
	}
	h.authManager.RefreshOAuthUsage(c.Request.Context())
	h.authManager.RefreshUpstreamQuotas(c.Request.Context())
	c.JSON(http.StatusOK, h.pacingPayload(c.Query("provider")))
}

// activePacingConfig returns the live selector's pacing config, or the defaults.
func (h *Handler) activePacingConfig() (coreauth.PacingConfig, bool) {
	if h != nil && h.authManager != nil {
		if paced := coreauth.UnwrapPacedSelector(h.authManager.Selector()); paced != nil {
			return paced.Config(), true
		}
	}
	return h.configuredPacingConfig(), false
}

// configuredPacingConfig converts the stored routing.pacing (used for previews
// while another strategy is active, so the page shows what "paced" would do).
func (h *Handler) configuredPacingConfig() coreauth.PacingConfig {
	cfg := coreauth.DefaultPacingConfig()
	if h == nil || h.cfg == nil {
		return cfg
	}
	p := h.cfg.Routing.Pacing
	if len(p.Curve) > 0 {
		if curve, err := coreauth.ParsePacingCurve(p.Curve); err == nil {
			cfg.Curve = curve
		}
	}
	if d, set, err := coreauth.ParsePacingDuration(p.LandBefore); err == nil && set {
		cfg.LandBefore = d
	}
	if d, set, err := coreauth.ParsePacingDuration(p.RescueWindow); err == nil && set {
		cfg.RescueWindow = d
	}
	if p.Avoid5hAbove != nil {
		cfg.Avoid5hAbove = *p.Avoid5hAbove
	}
	return cfg.Normalized()
}

func (h *Handler) pacingPayload(providerFilter string) gin.H {
	cfg, active := h.activePacingConfig()
	strategy := ""
	if h != nil && h.cfg != nil {
		strategy, _ = normalizeRoutingStrategy(h.cfg.Routing.Strategy)
	}
	out := gin.H{
		"strategy":       strategy,
		"active":         active,
		"curve":          cfg.Curve.Pairs(),
		"curve_text":     cfg.Curve.String(),
		"land_before":    coreauth.FormatPacingDuration(cfg.LandBefore),
		"rescue_window":  coreauth.FormatPacingDuration(cfg.RescueWindow),
		"avoid_5h_above": cfg.Avoid5hAbove,
		"ranking":        "need-rate",
	}
	if h != nil && h.cfg != nil {
		p := h.cfg.Routing.Pacing
		out["config"] = pacingConfigView(h.cfg.Routing.Strategy, p)
	}
	if h == nil || h.authManager == nil {
		out["providers"] = gin.H{}
		return out
	}
	out["poll_oauth_usage"] = h.authManager.OAuthUsagePollInterval().String()
	polls := make(map[string]coreauth.OAuthUsageStatus)
	for _, st := range h.authManager.OAuthUsageStatuses() {
		polls[st.AuthID] = st
	}
	now := time.Now()
	byProvider := make(map[string][]*coreauth.Auth)
	for _, auth := range h.authManager.List() {
		if auth == nil {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(auth.Provider))
		if provider != "claude" && provider != "codex" {
			continue
		}
		if providerFilter != "" && !strings.EqualFold(providerFilter, provider) {
			continue
		}
		if coreauth.IsConfigAPIKeyAuth(auth) && !coreauth.IsChainedProxyAuth(auth) {
			continue // direct first-party API key: no subscription week to pace
		}
		byProvider[provider] = append(byProvider[provider], auth)
	}
	providers := gin.H{}
	for provider, auths := range byProvider {
		var eligible, excluded []*coreauth.Auth
		for _, auth := range auths {
			if auth.Disabled || auth.Status == coreauth.StatusDisabled || coreauth.ChainedProxyDisabled(auth) {
				excluded = append(excluded, auth)
				continue
			}
			eligible = append(eligible, auth)
		}
		entries := make([]gin.H, 0, len(auths))
		var next string
		for i, r := range coreauth.RankPaced(eligible, "", now, cfg) {
			entry := pacingEntry(r.Auth, r.Info, now)
			entry["rank"] = i + 1
			entry["group"] = coreauth.PacedGroupName(r.Group)
			entry["score"] = round3(r.Score * 100)
			capInfo := coreauth.WeeklyCapStatus(r.Auth, now)
			entry["weekly_cap_blocked"] = capInfo.Blocked
			if capInfo.Blocked {
				entry["group"] = "weekly-cap-reached"
			} else if next == "" {
				next = pacingLabel(r.Auth)
			}
			if poll, ok := polls[r.Auth.ID]; ok {
				entry["oauth_usage_poll"] = poll
			}
			entries = append(entries, entry)
		}
		for _, auth := range excluded {
			entry := pacingEntry(auth, coreauth.PacingStatus(auth, "", now, cfg), now)
			entry["group"] = "disabled"
			entries = append(entries, entry)
		}
		providers[provider] = gin.H{"next_new_session": next, "credentials": entries}
	}
	out["providers"] = providers
	return out
}

func pacingLabel(auth *coreauth.Auth) string {
	if email := authEmail(auth); email != "" {
		if coreauth.IsChainedProxyAuth(auth) && auth.Prefix != "" {
			return auth.Prefix + "/" + email
		}
		return email
	}
	if v := authAttribute(auth, coreauth.AttributeQuotaSourceEmail); v != "" {
		if auth.Prefix != "" {
			return auth.Prefix + "/" + v
		}
		return v
	}
	if auth.Prefix != "" {
		return auth.Prefix + "/" + auth.ID
	}
	return auth.ID
}

func roundPct(v float64) float64 {
	return float64(int64(v*1000+0.5*sign(v))) / 10
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

func sign(v float64) float64 {
	if v < 0 {
		return -1
	}
	return 1
}

// pacingEntry renders one credential's pacing position (percent values).
func pacingEntry(auth *coreauth.Auth, info coreauth.PacingInfo, now time.Time) gin.H {
	auth.EnsureIndex()
	entry := gin.H{
		"id":             auth.ID,
		"auth_index":     auth.Index,
		"label":          pacingLabel(auth),
		"chained":        coreauth.IsChainedProxyAuth(auth),
		"known":          info.Known,
		"cap_pct":        roundPct(info.Cap),
		"curve_override": info.CurveOverride,
	}
	if info.CurveOverride {
		entry["curve"] = info.Curve.Pairs()
	}
	if info.FiveHourKnown {
		entry["five_hour_pct"] = roundPct(info.FiveHour)
	}
	if info.Known {
		entry["reset"] = info.Reset.UTC().Format(time.RFC3339)
		entry["elapsed_days"] = float64(int64(info.ElapsedDays*100+0.5)) / 100
		entry["planned_pct"] = roundPct(info.Planned)
		entry["allowance_pct"] = roundPct(info.Allowance)
		entry["used_pct"] = roundPct(info.Used)
		entry["behind_pct"] = roundPct(info.Behind)
		entry["target_pct"] = roundPct(info.Target)
		entry["remaining_pct"] = roundPct(info.Remaining)
		entry["hours_left"] = round3(info.HoursLeft)
		entry["hours_to_reset"] = round3(info.HoursToReset)
		entry["need_rate_pct_per_hour"] = round3(info.NeedRate * 100)
		entry["need_pct_next_24h"] = roundPct(info.NeedRate * math.Min(24, info.HoursLeft))
		entry["in_rescue_window"] = info.InRescueWindow
	}
	return entry
}

// pacingAuthFileFields adds the pacing block to an /auth-files entry.
func (h *Handler) pacingAuthFileFields(auth *coreauth.Auth, entry gin.H) {
	if auth == nil || entry == nil {
		return
	}
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	if provider != "claude" && provider != "codex" {
		return
	}
	cfg, _ := h.activePacingConfig()
	now := time.Now()
	info := coreauth.PacingStatus(auth, "", now, cfg)
	if !info.Known && !info.CurveOverride {
		return
	}
	entry["pacing"] = pacingEntry(auth, info, now)
}

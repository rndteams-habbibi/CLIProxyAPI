package management

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// GetUpstreamQuotas lists chained api-key credentials (another CLIProxyAPI as
// base-url) together with their observed usage windows and weekly cap.
//
//	GET  /v8/management/credentials/upstream-quotas            last known state
//	POST /v8/management/credentials/upstream-quotas/refresh    poll every quota-source now
func (h *Handler) GetUpstreamQuotas(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"credentials": h.upstreamQuotaEntries()})
}

// RefreshUpstreamQuotas polls every quota-source now and returns the result.
func (h *Handler) RefreshUpstreamQuotas(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "auth manager unavailable"})
		return
	}
	h.authManager.RefreshUpstreamQuotas(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{"credentials": h.upstreamQuotaEntries()})
}

func (h *Handler) upstreamQuotaEntries() []gin.H {
	if h == nil || h.authManager == nil {
		return []gin.H{}
	}
	polls := make(map[string]coreauth.UpstreamQuotaStatus)
	for _, st := range h.authManager.UpstreamQuotaStatuses() {
		polls[st.AuthID] = st
	}
	now := time.Now()
	out := make([]gin.H, 0)
	for _, auth := range h.authManager.List() {
		if auth == nil || !coreauth.IsConfigAPIKeyAuth(auth) {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(auth.Provider))
		if provider != "claude" && provider != "codex" {
			continue
		}
		baseURL := strings.TrimSpace(authAttribute(auth, "base_url"))
		if baseURL == "" && !coreauth.HasUpstreamQuotaSource(auth) {
			continue // direct first-party API key, not a chained proxy
		}
		auth.EnsureIndex()
		unavailable, status, statusMessage, nextRetryAfter := reconcileAuthFileCooldownState(auth, now.UTC())
		entry := gin.H{
			"id":             auth.ID,
			"auth_index":     auth.Index,
			"provider":       provider,
			"prefix":         auth.Prefix,
			"base_url":       baseURL,
			"priority":       authAttribute(auth, "priority"),
			"disabled":       auth.Disabled,
			"status":         status,
			"status_message": statusMessage,
			"unavailable":    unavailable,
			"quota":          quotaObservationPayloadForProvider(auth.Provider, auth.Quota),
			"quota_source":   coreauth.HasUpstreamQuotaSource(auth),
		}
		if !nextRetryAfter.IsZero() {
			entry["next_retry_after"] = nextRetryAfter
		}
		if capInfo := coreauth.WeeklyCapStatus(auth, now); capInfo.Cap > 0 {
			entry[coreauth.WeeklyCapMetadataKey] = capInfo.Cap
			entry["weekly_cap_blocked"] = capInfo.Blocked
			if capInfo.Blocked && !capInfo.Until.IsZero() {
				entry["weekly_cap_until"] = capInfo.Until.UTC().Format(time.RFC3339)
			}
		}
		if poll, ok := polls[auth.ID]; ok {
			entry["poll"] = poll
		}
		out = append(out, entry)
	}
	return out
}

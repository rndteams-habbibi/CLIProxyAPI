package management

import (
	"math"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// subscriptionAuthFileFields adds the fork's display-only subscription block
// to a /credentials entry:
//
//	"subscription": {
//	  "renews_at": "2026-11-13", "period": "monthly", "ends_at": "",
//	  "next_renewal": "2027-01-13T00:00:00Z", "days_to_renewal": 29.1,
//	  "ends_in_days": null, "status": "ok", "source": "manual"
//	}
//
// Date-only values are read as midnight in the proxy's local time zone.
func (h *Handler) subscriptionAuthFileFields(auth *coreauth.Auth, entry gin.H) {
	if auth == nil || entry == nil {
		return
	}
	now := time.Now()
	info := coreauth.SubscriptionStatus(auth, now, time.Local)
	if !info.Known() {
		return
	}
	entry["subscription"] = subscriptionEntry(info, now)
}

func subscriptionEntry(info coreauth.SubscriptionInfo, now time.Time) gin.H {
	out := gin.H{
		"renews_at": info.RenewsAt,
		"period":    info.Period,
		"ends_at":   info.EndsAt,
		"status":    info.Status,
		"source":    info.Source,
	}
	days := func(t time.Time) float64 { return math.Round(t.Sub(now).Hours()/24*10) / 10 }
	if !info.NextRenewal.IsZero() {
		out["next_renewal"] = info.NextRenewal.UTC().Format(time.RFC3339)
		out["days_to_renewal"] = days(info.NextRenewal)
	}
	if !info.EndsAtTime.IsZero() {
		out["ends_at_time"] = info.EndsAtTime.UTC().Format(time.RFC3339)
		out["ends_in_days"] = days(info.EndsAtTime)
	}
	return out
}

package cliproxy

import (
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// pacingConfigFromRouting converts routing.pacing into the selector config.
// An invalid curve logs a warning and falls back to the default curve.
func pacingConfigFromRouting(p config.RoutingPacing) coreauth.PacingConfig {
	cfg := coreauth.DefaultPacingConfig()
	if len(p.Curve) > 0 {
		curve, err := coreauth.ParsePacingCurve(p.Curve)
		if err != nil {
			log.WithError(err).Warn("routing.pacing.curve is invalid; using the default curve")
		} else {
			cfg.Curve = curve
		}
	}
	if d, set, err := coreauth.ParsePacingDuration(p.LandBefore); err != nil {
		log.Warnf("routing.pacing.land-before %q is invalid; using %s", p.LandBefore, cfg.LandBefore)
	} else if set {
		cfg.LandBefore = d
	}
	if d, set, err := coreauth.ParsePacingDuration(p.RescueWindow); err != nil {
		log.Warnf("routing.pacing.rescue-window %q is invalid; using %s", p.RescueWindow, cfg.RescueWindow)
	} else if set {
		cfg.RescueWindow = d
	}
	if p.Avoid5hAbove != nil {
		cfg.Avoid5hAbove = *p.Avoid5hAbove
	}
	return cfg.Normalized()
}

// oauthUsagePollInterval returns how often local Claude OAuth accounts' usage
// is read: routing.pacing.poll-oauth-usage, defaulting to 5m under the paced
// strategy and off otherwise. Intervals below a minute are raised to a minute.
func oauthUsagePollInterval(cfg *config.Config) time.Duration {
	if cfg == nil {
		return 0
	}
	raw := strings.TrimSpace(cfg.Routing.Pacing.PollOAuthUsage)
	if raw == "" {
		if normalizedRoutingRuntimeState(cfg).strategy == "paced" {
			return 5 * time.Minute
		}
		return 0
	}
	if raw == "0" || strings.EqualFold(raw, "off") || strings.EqualFold(raw, "false") {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		log.Warnf("routing.pacing.poll-oauth-usage %q is invalid; OAuth usage polling disabled", raw)
		return 0
	}
	if d < time.Minute {
		d = time.Minute
	}
	return d
}

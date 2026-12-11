package management

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// PatchPacingConfig edits routing.strategy and routing.pacing in config.yaml
// (fork). Every field is optional; null removes the field so its default applies.
//
//	PATCH /v0/management/pacing/config
//	{"strategy":"paced", "curve":[[3,60],[7,100]], "landing":1.05,
//	 "avoid_5h_above":90, "poll_oauth_usage":"5m"}
//
// The change hot-reloads: the live paced selector keeps its session bindings.
func (h *Handler) PatchPacingConfig(c *gin.Context) {
	var body map[string]json.RawMessage
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if len(body) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "nothing to change"})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "config unavailable"})
		return
	}
	routing := h.cfg.Routing
	for key, raw := range body {
		isNull := strings.TrimSpace(string(raw)) == "null"
		var errField error
		switch key {
		case "strategy":
			var s string
			if isNull || json.Unmarshal(raw, &s) != nil {
				errField = fmt.Errorf("strategy must be a string")
				break
			}
			normalized, ok := normalizeRoutingStrategy(s)
			if !ok {
				errField = fmt.Errorf("unknown strategy %q", s)
				break
			}
			routing.Strategy = normalized
		case "curve":
			if isNull {
				routing.Pacing.Curve = nil
				break
			}
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				errField = err
				break
			}
			curve, err := coreauth.ParsePacingCurve(v)
			if err != nil {
				errField = err
				break
			}
			routing.Pacing.Curve = curve.Pairs()
		case "landing":
			if isNull {
				routing.Pacing.Landing = 0
				break
			}
			var f float64
			if err := json.Unmarshal(raw, &f); err != nil {
				errField = fmt.Errorf("landing must be a number")
				break
			}
			if f > 2 { // percent, e.g. 105
				f /= 100
			}
			if math.IsNaN(f) || f < 1 || f > 1.1 {
				errField = fmt.Errorf("landing must be between 1.0 and 1.1 (100%%..110%%)")
				break
			}
			routing.Pacing.Landing = f
		case "avoid_5h_above":
			if isNull {
				routing.Pacing.Avoid5hAbove = nil
				break
			}
			var f float64
			if err := json.Unmarshal(raw, &f); err != nil {
				errField = fmt.Errorf("avoid_5h_above must be a number")
				break
			}
			if f > 1 {
				f /= 100
			}
			if math.IsNaN(f) || f < 0 || f > 1 {
				errField = fmt.Errorf("avoid_5h_above must be 0 (off) or a percentage up to 100")
				break
			}
			f = math.Round(f*1000) / 1000
			routing.Pacing.Avoid5hAbove = &f
		case "poll_oauth_usage":
			if isNull {
				routing.Pacing.PollOAuthUsage = ""
				break
			}
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				errField = fmt.Errorf("poll_oauth_usage must be a duration string such as \"5m\" or \"off\"")
				break
			}
			s = strings.TrimSpace(s)
			switch strings.ToLower(s) {
			case "", "0", "off", "false":
				if s == "" {
					routing.Pacing.PollOAuthUsage = ""
				} else {
					routing.Pacing.PollOAuthUsage = "0"
				}
			default:
				d, err := time.ParseDuration(s)
				if err != nil || d < time.Minute {
					errField = fmt.Errorf("poll_oauth_usage must be at least 1m (or \"off\")")
					break
				}
				routing.Pacing.PollOAuthUsage = s
			}
		default:
			errField = fmt.Errorf("unknown field %q (accepted: strategy, curve, landing, avoid_5h_above, poll_oauth_usage)", key)
		}
		if errField != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": errField.Error()})
			return
		}
	}
	previous := h.cfg.Routing
	h.cfg.Routing = routing
	snapshot, ok := h.saveConfigAndSnapshotLocked(c)
	if !ok {
		h.cfg.Routing = previous
		return
	}
	h.reloadConfigAfterManagementSaveAsync(c.Request.Context(), snapshot)
	c.JSON(http.StatusOK, gin.H{"status": "ok", "routing": pacingConfigView(routing.Strategy, routing.Pacing.Curve, routing.Pacing.Landing, routing.Pacing.Avoid5hAbove, routing.Pacing.PollOAuthUsage)})
}

// pacingConfigView is the stored (not effective) routing.pacing as JSON.
func pacingConfigView(strategy string, curve [][]float64, landing float64, avoid *float64, poll string) gin.H {
	normalized, _ := normalizeRoutingStrategy(strategy)
	out := gin.H{"strategy": normalized, "curve": curve, "landing": landing, "poll_oauth_usage": poll}
	if avoid != nil {
		out["avoid_5h_above"] = *avoid
	} else {
		out["avoid_5h_above"] = nil
	}
	return out
}

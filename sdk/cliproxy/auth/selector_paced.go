package auth

import (
	"context"
	"sort"
	"sync/atomic"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// PacedSelector spreads each credential's weekly quota over its own weekly
// window. Every credential follows a plan curve (default: 60% of its weekly
// allowance by day 3, the rest evenly to the reset); a new conversation goes to
// the credential furthest behind its plan.
//
// Ordering:
//  1. credentials under plan, most behind first;
//  2. credentials whose usage is not known yet (one request or poll reveals it);
//  3. credentials ahead of plan, least ahead first (never refused: pacing steers,
//     the hard weekly_cap and upstream 429s still block);
//  4. credentials whose 5h window is nearly full (Avoid5hAbove), same order.
//
// Ties go to the sooner weekly reset, then the credential ID.
//
// Pacing only ranks the fallback pick. Wrapped in routing.session-affinity, an
// established conversation keeps its credential (and prompt cache) even after
// that credential passes its plan; it moves only when the credential becomes
// unavailable (weekly_cap reached, quota 429, auth failure).
type PacedSelector struct {
	cfg atomic.Pointer[PacingConfig]
	// now is a test hook; nil means time.Now.
	now func() time.Time
}

// NewPacedSelector returns a selector using cfg (defaults fill missing fields).
func NewPacedSelector(cfg PacingConfig) *PacedSelector {
	s := &PacedSelector{}
	s.SetConfig(cfg)
	return s
}

// SetConfig atomically replaces the pacing configuration.
func (s *PacedSelector) SetConfig(cfg PacingConfig) {
	if s == nil {
		return
	}
	normalized := cfg.Normalized()
	s.cfg.Store(&normalized)
}

// Config returns the active pacing configuration.
func (s *PacedSelector) Config() PacingConfig {
	if s == nil {
		return DefaultPacingConfig()
	}
	if cfg := s.cfg.Load(); cfg != nil {
		return *cfg
	}
	return DefaultPacingConfig()
}

// UnwrapPacedSelector extracts the *PacedSelector from a bare selector or a
// SessionAffinitySelector wrapper.
func UnwrapPacedSelector(selector Selector) *PacedSelector {
	if paced, ok := selector.(*PacedSelector); ok {
		return paced
	}
	if affinity, ok := selector.(*SessionAffinitySelector); ok && affinity != nil {
		if paced, okFallback := affinity.fallback.(*PacedSelector); okFallback {
			return paced
		}
	}
	return nil
}

// Pick implements Selector.
func (s *PacedSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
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
	ranked := RankPaced(available, model, now, s.Config())
	return ranked[0].Auth, nil
}

// PacedRank is one credential's ranking for new conversations.
type PacedRank struct {
	Auth   *Auth
	Info   PacingInfo
	Group  int // 0 under plan, 1 unknown, 2 ahead of plan, 3 5h nearly full
	Behind float64
}

// PacedGroupName labels a PacedRank group for status output.
func PacedGroupName(group int) string {
	switch group {
	case 0:
		return "under-plan"
	case 1:
		return "unknown"
	case 2:
		return "ahead-of-plan"
	default:
		return "5h-nearly-full"
	}
}

// RankPaced orders auths for new conversations (best first).
func RankPaced(auths []*Auth, model string, now time.Time, cfg PacingConfig) []PacedRank {
	cfg = cfg.Normalized()
	ranked := make([]PacedRank, 0, len(auths))
	for _, candidate := range auths {
		info := PacingStatus(candidate, model, now, cfg)
		r := PacedRank{Auth: candidate, Info: info, Behind: info.rankBehind(cfg.Landing)}
		switch {
		case cfg.Avoid5hAbove > 0 && info.FiveHourKnown && info.FiveHour >= cfg.Avoid5hAbove:
			r.Group = 3
		case !info.Known:
			r.Group = 1
		case r.Behind > 0:
			r.Group = 0
		default:
			r.Group = 2
		}
		ranked = append(ranked, r)
	}
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].less(ranked[j]) })
	return ranked
}

func (a PacedRank) less(b PacedRank) bool {
	if a.Group != b.Group {
		return a.Group < b.Group
	}
	if a.Info.Known && b.Info.Known {
		if a.Behind != b.Behind {
			return a.Behind > b.Behind
		}
		if !a.Info.Reset.Equal(b.Info.Reset) {
			return a.Info.Reset.Before(b.Info.Reset)
		}
	} else if a.Info.Known != b.Info.Known {
		return a.Info.Known
	}
	return a.Auth.ID < b.Auth.ID
}

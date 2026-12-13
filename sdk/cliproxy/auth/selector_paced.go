package auth

import (
	"context"
	"sort"
	"sync/atomic"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// PacedSelector spreads each credential's weekly quota over its own weekly
// window so every credential lands on its weekly cap just before its reset.
//
// Each time a new conversation starts, every credential's remaining quota
// (cap − used) is re-planned over the hours left until its landing point
// (reset − land-before), following the plan curve's shape (default: 60% of the
// week's allowance by day 3, the rest evenly to the reset). The score is the
// usage rate the credential needs over the next 24h (or until landing, if
// sooner) to stay on that plan: lots left and little time left means a high
// rate. New conversations go to the highest rate. A credential that gets many
// conversations sees its remaining quota shrink and its rate fall, so the load
// moves on by itself; nothing burns a whole week in a day.
//
// Ordering:
//  1. credentials with quota left to spend, highest required rate first (an
//     account ahead of the curve still has quota, it just needs a lower rate);
//  2. credentials whose usage is not known yet (one request or poll reveals it);
//  3. credentials at or past their target, least over first (never refused:
//     pacing steers, the hard weekly_cap and upstream 429s still block);
//  4. credentials whose 5h window is nearly full (Avoid5hAbove), same order.
//
// Ties go to the sooner weekly reset, then the credential ID.
//
// Wrapped in routing.session-affinity, an established conversation keeps its
// credential (and prompt cache). It moves when the credential becomes
// unavailable (weekly_cap reached, quota 429, auth failure), or, with a
// RescueWindow, to a credential close to its reset with quota that would
// otherwise expire unused (see PacedRescueTarget).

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
	Auth  *Auth
	Info  PacingInfo
	Group int // 0 quota to spend, 1 unknown, 2 at/past target, 3 5h nearly full
	// Score is the ranking key within a group (NeedRate, higher first).
	Score float64
}

// PacedGroupName labels a PacedRank group for status output.
func PacedGroupName(group int) string {
	switch group {
	case 0:
		return "to-spend"
	case 1:
		return "unknown"
	case 2:
		return "at-target"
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
		r := PacedRank{Auth: candidate, Info: info, Score: info.NeedRate}
		switch {
		case cfg.Avoid5hAbove > 0 && info.FiveHourKnown && info.FiveHour >= cfg.Avoid5hAbove:
			r.Group = 3
		case !info.Known:
			r.Group = 1
		case info.Remaining > 0:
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
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if !a.Info.Reset.Equal(b.Info.Reset) {
			return a.Info.Reset.Before(b.Info.Reset)
		}
	} else if a.Info.Known != b.Info.Known {
		return a.Info.Known
	}
	return a.Auth.ID < b.Auth.ID
}

// PacedRescueTarget decides whether a running conversation bound to bound
// should move so quota that is about to expire gets used. candidates are the
// credentials a new conversation could get now. It returns the credential to
// move to, or nil to keep the binding.
//
// A move happens only when the best-ranked candidate (a) is another credential
// with quota to spend, (b) is within RescueWindow of its weekly reset, (c) has
// its 5h window below Avoid5hAbove (otherwise it would rank lower), and (d)
// needs at least pacingRescueFactor times the usage rate of the bound
// credential, which must not be landing itself. A bound credential at or past
// its target always qualifies. The move costs one prompt-cache rebuild, paid
// with quota that would otherwise be lost at the reset. Once moved, the
// conversation stays: its new credential is in its own rescue window.
func (s *PacedSelector) PacedRescueTarget(bound *Auth, model string, candidates []*Auth) *Auth {
	if s == nil || bound == nil || len(candidates) == 0 {
		return nil
	}
	cfg := s.Config()
	if cfg.RescueWindow <= 0 {
		return nil
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	own := PacingStatus(bound, model, now, cfg)
	if !own.Known || own.InRescueWindow {
		return nil
	}
	var best *PacedRank
	for _, r := range RankPaced(candidates, model, now, cfg) {
		if r.Auth.ID == bound.ID {
			continue
		}
		r := r
		best = &r
		break
	}
	if best == nil || best.Group != 0 || !best.Info.InRescueWindow {
		return nil
	}
	if own.Remaining > 0 && best.Score < pacingRescueFactor*own.NeedRate {
		return nil
	}
	return best.Auth
}

// pacedRescueTarget asks a paced fallback selector whether the conversation
// bound to bound should move (see PacedSelector.PacedRescueTarget).
func (s *SessionAffinitySelector) pacedRescueTarget(bound *Auth, model string, candidates []*Auth) *Auth {
	if s == nil || bound == nil {
		return nil
	}
	paced, ok := s.fallback.(*PacedSelector)
	if !ok {
		return nil
	}
	return paced.PacedRescueTarget(bound, model, candidates)
}

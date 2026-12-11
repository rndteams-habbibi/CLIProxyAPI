package auth

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

// OAuth usage polling (fork): reads each local Claude OAuth account's usage from
// api.anthropic.com/api/oauth/usage (the request the management dashboard's
// quota card makes) and stores it as the account's passive quota snapshot. That
// keeps weekly usage known for idle accounts, after restarts, and when the
// account is also used outside the proxy, so paced routing and weekly_cap see
// real numbers. Chained proxy accounts are read by the upstream quota poller.

const (
	oauthUsageMaxBackoff = 30 * time.Minute
	oauthUsageJitter     = 30 * time.Second
)

// oauthUsageURL is a variable so tests can point it at a local server.
var oauthUsageURL = claudeUsageURL

// OAuthUsageStatus describes the last usage read for one OAuth account.
type OAuthUsageStatus struct {
	AuthID        string    `json:"id"`
	LastPollAt    time.Time `json:"last_poll_at,omitempty"`
	LastSuccessAt time.Time `json:"last_success_at,omitempty"`
	NextPollAt    time.Time `json:"next_poll_at,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	failures      int
}

type oauthUsagePoller struct {
	interval atomic.Int64 // time.Duration; 0 = disabled
	mu       sync.Mutex
	state    map[string]*OAuthUsageStatus
	running  map[string]bool
	client   *http.Client
	now      func() time.Time
}

func (m *Manager) oauthUsage() *oauthUsagePoller {
	m.oauthUsageOnce.Do(func() {
		m.oauthUsagePoller = &oauthUsagePoller{
			state:   make(map[string]*OAuthUsageStatus),
			running: make(map[string]bool),
			client:  &http.Client{Timeout: upstreamQuotaHTTPTimeout},
			now:     time.Now,
		}
	})
	return m.oauthUsagePoller
}

// SetOAuthUsagePollInterval sets how often local Claude OAuth accounts' usage
// is read; 0 disables polling. Polls run on the upstream quota poller's loop.
func (m *Manager) SetOAuthUsagePollInterval(d time.Duration) {
	if m == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	m.oauthUsage().interval.Store(int64(d))
}

// OAuthUsagePollInterval returns the configured polling interval (0 = off).
func (m *Manager) OAuthUsagePollInterval() time.Duration {
	if m == nil {
		return 0
	}
	return time.Duration(m.oauthUsage().interval.Load())
}

// isOAuthUsagePollable reports whether auth is a local Claude OAuth account.
func isOAuthUsagePollable(auth *Auth) bool {
	if auth == nil || auth.Disabled || auth.Status == StatusDisabled {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") {
		return false
	}
	if auth.AuthKind() != AuthKindOAuth || IsChainedProxyAuth(auth) || HasUpstreamQuotaSource(auth) {
		return false
	}
	return authAccessToken(auth) != ""
}

// RefreshOAuthUsage reads every local Claude OAuth account now and waits.
func (m *Manager) RefreshOAuthUsage(ctx context.Context) {
	m.pollDueOAuthUsage(ctx, true)
}

func (m *Manager) pollDueOAuthUsage(ctx context.Context, force bool) {
	if m == nil {
		return
	}
	p := m.oauthUsage()
	interval := time.Duration(p.interval.Load())
	if interval <= 0 && !force {
		return
	}
	now := p.now()
	var due []*Auth
	m.mu.RLock()
	for _, auth := range m.auths {
		if isOAuthUsagePollable(auth) {
			due = append(due, auth.Clone())
		}
	}
	m.mu.RUnlock()
	sort.Slice(due, func(i, j int) bool { return due[i].ID < due[j].ID })

	var wg sync.WaitGroup
	p.mu.Lock()
	for id := range p.state {
		if !containsAuthID(due, id) {
			delete(p.state, id)
		}
	}
	for _, auth := range due {
		if st := p.state[auth.ID]; !force && st != nil && now.Before(st.NextPollAt) {
			continue
		}
		if p.running[auth.ID] {
			continue
		}
		p.running[auth.ID] = true
		wg.Add(1)
		go func(auth *Auth) {
			defer wg.Done()
			m.pollOAuthUsage(ctx, p, auth, interval)
			p.mu.Lock()
			delete(p.running, auth.ID)
			p.mu.Unlock()
		}(auth)
	}
	p.mu.Unlock()
	wg.Wait()
}

func (m *Manager) pollOAuthUsage(ctx context.Context, p *oauthUsagePoller, auth *Auth, interval time.Duration) {
	if interval <= 0 {
		interval = upstreamQuotaPollInterval
	}
	now := p.now()
	status := OAuthUsageStatus{AuthID: auth.ID, LastPollAt: now}
	p.mu.Lock()
	if prev := p.state[auth.ID]; prev != nil {
		status.LastSuccessAt, status.failures = prev.LastSuccessAt, prev.failures
	}
	p.mu.Unlock()

	var (
		err       error
		throttled bool
	)
	if exp, ok := auth.AccessTokenExpirationTime(); ok && !exp.IsZero() && !exp.After(now) {
		// The refresh loop renews it; reading with a stale token only earns a 401.
		err = fmt.Errorf("access token expired at %s; waiting for refresh", exp.UTC().Format(time.RFC3339))
	} else {
		var headers http.Header
		headers, throttled, err = m.fetchOAuthUsage(ctx, p, auth)
		if err == nil && !m.observeUpstreamQuota(auth.ID, headers, now) {
			err = fmt.Errorf("usage response carried no recognizable quota windows")
		}
	}
	jitter := time.Duration(rand.Int64N(int64(2*oauthUsageJitter))) - oauthUsageJitter
	if err != nil {
		status.failures++
		status.LastError = err.Error()
		backoff := upstreamQuotaRetryBackoff
		if throttled {
			backoff = interval
			for i := 1; i < status.failures && backoff < oauthUsageMaxBackoff; i++ {
				backoff *= 2
			}
			if backoff > oauthUsageMaxBackoff {
				backoff = oauthUsageMaxBackoff
			}
		}
		status.NextPollAt = now.Add(backoff + jitter)
		log.Debugf("oauth usage poll for %s failed: %v", auth.ID, err)
	} else {
		status.failures = 0
		status.LastSuccessAt = now
		status.NextPollAt = now.Add(interval + jitter)
	}
	p.mu.Lock()
	p.state[auth.ID] = &status
	p.mu.Unlock()
}

// fetchOAuthUsage performs the usage request with the account's own token and
// transport (so a per-account proxy_url is honoured). throttled reports a 429.
func (m *Manager) fetchOAuthUsage(ctx context.Context, p *oauthUsagePoller, auth *Auth) (http.Header, bool, error) {
	token := authAccessToken(auth)
	if token == "" {
		return nil, false, fmt.Errorf("no access token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oauthUsageURL, nil)
	if err != nil {
		return nil, false, err
	}
	for k, v := range claudeUsageHeaders {
		req.Header.Set(k, strings.ReplaceAll(v, "$TOKEN$", token))
	}
	client := p.client
	if rt := m.roundTripperFor(auth); rt != nil {
		client = &http.Client{Timeout: upstreamQuotaHTTPTimeout, Transport: rt}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("usage request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, upstreamQuotaMaxBody))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("usage request returned %d: %s", resp.StatusCode, truncateForError(string(raw)))
	}
	headers, err := ClaudeUsageToQuotaHeaders(raw)
	return headers, false, err
}

// OAuthUsageStatuses lists the last poll result for every polled OAuth account.
func (m *Manager) OAuthUsageStatuses() []OAuthUsageStatus {
	if m == nil {
		return nil
	}
	p := m.oauthUsage()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]OAuthUsageStatus, 0, len(p.state))
	for _, st := range p.state {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AuthID < out[j].AuthID })
	return out
}

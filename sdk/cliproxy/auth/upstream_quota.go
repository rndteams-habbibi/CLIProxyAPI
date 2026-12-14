package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	log "github.com/sirupsen/logrus"
)

// Attributes set on a config api-key credential that chains another CLIProxyAPI
// (base-url pointing at it). They let this proxy read the real account's usage
// through the upstream proxy's management api-call: the same request the
// upstream's own management dashboard makes to show its quota cards.
const (
	AttributeQuotaSourceURL       = "quota_source_url"
	AttributeQuotaSourceKey       = "quota_source_key"
	AttributeQuotaSourceAuthIndex = "quota_source_auth_index"
	AttributeQuotaSourceEmail     = "quota_source_email"
)

const (
	upstreamQuotaTick         = time.Minute
	upstreamQuotaPollInterval = 5 * time.Minute
	upstreamQuotaRetryBackoff = 2 * time.Minute
	upstreamQuotaHTTPTimeout  = 30 * time.Second
	upstreamQuotaMaxBody      = 4 << 20

	claudeUsageURL = "https://api.anthropic.com/api/oauth/usage"
	codexUsageURL  = "https://chatgpt.com/backend-api/wham/usage"
)

// Request headers mirror the upstream management dashboard's quota cards.
var (
	claudeUsageHeaders = map[string]string{
		"Authorization":  "Bearer $TOKEN$",
		"Content-Type":   "application/json",
		"anthropic-beta": "oauth-2025-04-20",
		"User-Agent":     "claude-cli/2.1.280 (external, cli)",
	}
	codexUsageHeaders = map[string]string{
		"Authorization": "Bearer $TOKEN$",
		"Content-Type":  "application/json",
		"User-Agent":    "codex-tui/0.149.1 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.149.1)",
	}
)

// UpstreamQuotaStatus describes the last usage read for one chained credential.
type UpstreamQuotaStatus struct {
	AuthID         string    `json:"id"`
	AuthIndex      string    `json:"auth_index"`
	Provider       string    `json:"provider"`
	Prefix         string    `json:"prefix,omitempty"`
	BaseURL        string    `json:"base_url,omitempty"`
	ManagementURL  string    `json:"management_url"`
	UpstreamIndex  string    `json:"upstream_auth_index,omitempty"`
	UpstreamEmail  string    `json:"upstream_email,omitempty"`
	UpstreamStatus string    `json:"upstream_status,omitempty"`
	LastPollAt     time.Time `json:"last_poll_at,omitempty"`
	LastSuccessAt  time.Time `json:"last_success_at,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
}

type upstreamQuotaPoller struct {
	mu      sync.Mutex
	state   map[string]*UpstreamQuotaStatus
	running map[string]bool
	client  *http.Client
	cancel  context.CancelFunc
	now     func() time.Time
}

func newUpstreamQuotaPoller() *upstreamQuotaPoller {
	return &upstreamQuotaPoller{
		state:   make(map[string]*UpstreamQuotaStatus),
		running: make(map[string]bool),
		client:  &http.Client{Timeout: upstreamQuotaHTTPTimeout},
		now:     time.Now,
	}
}

// HasUpstreamQuotaSource reports whether auth reads its usage from another
// CLIProxyAPI's management API.
func HasUpstreamQuotaSource(auth *Auth) bool {
	return auth != nil && authAttribute(auth, AttributeQuotaSourceURL) != "" && authAttribute(auth, AttributeQuotaSourceKey) != ""
}

func (m *Manager) upstreamQuota() *upstreamQuotaPoller {
	m.upstreamQuotaOnce.Do(func() { m.upstreamQuotaPoller = newUpstreamQuotaPoller() })
	return m.upstreamQuotaPoller
}

// StartUpstreamQuotaPoller polls the usage of chained credentials that carry a
// quota source. Each credential is read every five minutes; failures retry
// after two minutes. Calling it again replaces the previous loop.
func (m *Manager) StartUpstreamQuotaPoller(parent context.Context) {
	if m == nil {
		return
	}
	p := m.upstreamQuota()
	ctx, cancel := context.WithCancel(parent)
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	p.cancel = cancel
	p.mu.Unlock()
	go func() {
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			m.pollDueUpstreamQuotas(ctx, false)
			m.pollDueOAuthUsage(ctx, false)
			timer.Reset(upstreamQuotaTick)
		}
	}()
}

// StopUpstreamQuotaPoller stops the background loop.
func (m *Manager) StopUpstreamQuotaPoller() {
	if m == nil {
		return
	}
	p := m.upstreamQuota()
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
	p.mu.Unlock()
}

// RefreshUpstreamQuotas reads every chained credential now and waits for it.
func (m *Manager) RefreshUpstreamQuotas(ctx context.Context) {
	m.pollDueUpstreamQuotas(ctx, true)
}

func (m *Manager) pollDueUpstreamQuotas(ctx context.Context, force bool) {
	if m == nil {
		return
	}
	p := m.upstreamQuota()
	now := p.now()
	var sources []*Auth
	m.mu.RLock()
	for _, auth := range m.auths {
		if auth == nil || auth.Disabled || auth.Status == StatusDisabled || !HasUpstreamQuotaSource(auth) {
			continue
		}
		sources = append(sources, auth.Clone())
	}
	m.mu.RUnlock()
	sort.Slice(sources, func(i, j int) bool { return sources[i].ID < sources[j].ID })

	var wg sync.WaitGroup
	p.mu.Lock()
	for id := range p.state {
		if !containsAuthID(sources, id) {
			delete(p.state, id)
		}
	}
	for _, auth := range sources {
		// A config reload re-synthesizes api-key credentials without their
		// quota snapshot; poll those right away instead of waiting out the interval.
		if st := p.state[auth.ID]; !force && st != nil && (st.LastError != "" || !auth.Quota.ObservedAt.IsZero()) {
			next := st.LastSuccessAt.Add(upstreamQuotaPollInterval)
			if st.LastError != "" {
				next = st.LastPollAt.Add(upstreamQuotaRetryBackoff)
			}
			if now.Before(next) {
				continue
			}
		}
		if p.running[auth.ID] {
			continue
		}
		p.running[auth.ID] = true
		wg.Add(1)
		go func(auth *Auth) {
			defer wg.Done()
			m.pollUpstreamQuota(ctx, p, auth)
			p.mu.Lock()
			delete(p.running, auth.ID)
			p.mu.Unlock()
		}(auth)
	}
	p.mu.Unlock()
	wg.Wait()
}

func containsAuthID(auths []*Auth, id string) bool {
	for _, auth := range auths {
		if auth.ID == id {
			return true
		}
	}
	return false
}

func (m *Manager) pollUpstreamQuota(ctx context.Context, p *upstreamQuotaPoller, auth *Auth) {
	auth.EnsureIndex()
	status := UpstreamQuotaStatus{
		AuthID:        auth.ID,
		AuthIndex:     auth.Index,
		Provider:      strings.ToLower(strings.TrimSpace(auth.Provider)),
		Prefix:        auth.Prefix,
		BaseURL:       authAttribute(auth, "base_url"),
		ManagementURL: authAttribute(auth, AttributeQuotaSourceURL),
		LastPollAt:    p.now(),
	}
	p.mu.Lock()
	if prev := p.state[auth.ID]; prev != nil {
		status.LastSuccessAt = prev.LastSuccessAt
		status.UpstreamIndex, status.UpstreamEmail, status.UpstreamStatus = prev.UpstreamIndex, prev.UpstreamEmail, prev.UpstreamStatus
	}
	p.mu.Unlock()

	headers, account, err := p.fetch(ctx, auth, status.Provider)
	if account != nil {
		status.UpstreamIndex, status.UpstreamEmail, status.UpstreamStatus = account.index, account.email, account.status
	}
	if err == nil && !m.observeUpstreamQuota(auth.ID, headers, status.LastPollAt) {
		err = errors.New("usage response carried no recognizable quota windows")
	}
	if err != nil {
		status.LastError = err.Error()
		log.Debugf("upstream quota poll for %s failed: %v", auth.ID, err)
	} else {
		status.LastSuccessAt = status.LastPollAt
	}
	p.mu.Lock()
	p.state[auth.ID] = &status
	p.mu.Unlock()
}

// observeUpstreamQuota stores polled usage as the credential's passive quota
// snapshot, exactly as if an upstream response had carried those headers, and
// republishes the credential so selection sees it immediately.
func (m *Manager) observeUpstreamQuota(id string, headers http.Header, observedAt time.Time) bool {
	if len(headers) == 0 {
		return false
	}
	release := m.lockAuthMutation(id)
	defer release()
	m.mu.Lock()
	auth, ok := m.auths[id]
	if !ok || auth == nil {
		m.mu.Unlock()
		return false
	}
	if !auth.Quota.ObserveResponseHeadersForProvider(auth.Provider, headers, observedAt) {
		m.mu.Unlock()
		return false
	}
	auth.Generation++
	auth.UpdatedAt = observedAt
	snapshot := auth.Clone()
	m.mu.Unlock()
	if m.scheduler != nil {
		m.scheduler.upsertAuth(snapshot)
	}
	return true
}

// UpstreamQuotaStatuses lists the last poll result for every chained credential.
func (m *Manager) UpstreamQuotaStatuses() []UpstreamQuotaStatus {
	if m == nil {
		return nil
	}
	p := m.upstreamQuota()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]UpstreamQuotaStatus, 0, len(p.state))
	for _, st := range p.state {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AuthID < out[j].AuthID })
	return out
}

type upstreamAccount struct {
	index     string
	email     string
	status    string
	accountID string
}

func (p *upstreamQuotaPoller) fetch(ctx context.Context, auth *Auth, provider string) (http.Header, *upstreamAccount, error) {
	if provider != "claude" && provider != "codex" {
		return nil, nil, fmt.Errorf("quota-source is not supported for provider %q", provider)
	}
	base := strings.TrimRight(authAttribute(auth, AttributeQuotaSourceURL), "/")
	key := authAttribute(auth, AttributeQuotaSourceKey)
	account, err := p.resolveAccount(ctx, base, key, provider, authAttribute(auth, AttributeQuotaSourceAuthIndex), authAttribute(auth, AttributeQuotaSourceEmail))
	if err != nil {
		return nil, account, err
	}
	call := map[string]any{"auth_index": account.index, "method": http.MethodGet}
	if provider == "claude" {
		call["url"] = claudeUsageURL
		call["header"] = claudeUsageHeaders
	} else {
		header := make(map[string]string, len(codexUsageHeaders)+1)
		for k, v := range codexUsageHeaders {
			header[k] = v
		}
		if account.accountID != "" {
			header["Chatgpt-Account-Id"] = account.accountID
		}
		call["url"] = codexUsageURL
		call["header"] = header
	}
	var resp struct {
		StatusCode int    `json:"status_code"`
		Body       string `json:"body"`
	}
	if err := p.managementJSON(ctx, http.MethodPost, base+"/v8/management/requests/api-call", key, call, &resp); err != nil {
		return nil, account, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, account, fmt.Errorf("usage request returned %d: %s", resp.StatusCode, truncateForError(resp.Body))
	}
	var headers http.Header
	if provider == "claude" {
		headers, err = ClaudeUsageToQuotaHeaders([]byte(resp.Body))
	} else {
		headers, err = CodexUsageToQuotaHeaders([]byte(resp.Body), p.now())
	}
	return headers, account, err
}

func (p *upstreamQuotaPoller) resolveAccount(ctx context.Context, base, key, provider, wantIndex, wantEmail string) (*upstreamAccount, error) {
	var listing struct {
		Files []map[string]any `json:"files"`
	}
	if err := p.managementJSON(ctx, http.MethodGet, base+"/v8/management/credentials", key, nil, &listing); err != nil {
		return nil, err
	}
	var candidates []*upstreamAccount
	for _, f := range listing.Files {
		fileProvider := strings.ToLower(firstNonEmpty(stringField(f, "provider"), stringField(f, "type")))
		if fileProvider != provider {
			continue
		}
		if chained, _ := f["chained"].(bool); chained {
			continue // the upstream's own chained proxies are not its accounts
		}
		acct := &upstreamAccount{index: stringField(f, "auth_index"), email: stringField(f, "email"), status: stringField(f, "status")}
		if claims, ok := f["id_token"].(map[string]any); ok {
			acct.accountID = stringField(claims, "chatgpt_account_id")
		}
		if acct.index == "" {
			continue
		}
		if wantIndex != "" && acct.index == wantIndex {
			return acct, nil
		}
		if wantEmail != "" && strings.EqualFold(acct.email, wantEmail) {
			return acct, nil
		}
		if disabled, _ := f["disabled"].(bool); disabled {
			continue
		}
		candidates = append(candidates, acct)
	}
	if wantIndex != "" || wantEmail != "" {
		return nil, fmt.Errorf("upstream has no %s account matching auth-index %q / email %q", provider, wantIndex, wantEmail)
	}
	switch len(candidates) {
	case 0:
		return nil, fmt.Errorf("upstream has no enabled %s account", provider)
	case 1:
		return candidates[0], nil
	default:
		return nil, fmt.Errorf("upstream has %d enabled %s accounts; set quota-source.email or auth-index", len(candidates), provider)
	}
}

func (p *upstreamQuotaPoller) managementJSON(ctx context.Context, method, url, key string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("upstream management unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, upstreamQuotaMaxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upstream management %s returned %d: %s", req.URL.Path, resp.StatusCode, truncateForError(string(raw)))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode upstream management response: %w", err)
	}
	return nil
}

// ClaudeUsageToQuotaHeaders converts an /api/oauth/usage body into the
// Anthropic-Ratelimit-Unified-* headers a Claude response would carry.
func ClaudeUsageToQuotaHeaders(body []byte) (http.Header, error) {
	var usage map[string]any
	if err := json.Unmarshal(body, &usage); err != nil {
		return nil, fmt.Errorf("decode claude usage: %w", err)
	}
	headers := make(http.Header)
	overall := "allowed"
	var latestReset int64
	for _, w := range []struct{ key, name string }{{"five_hour", "5h"}, {"seven_day", "7d"}} {
		window, ok := usage[w.key].(map[string]any)
		if !ok {
			continue
		}
		pct, okPct := numberField(window, "utilization")
		if !okPct {
			continue
		}
		resetAt, okReset := timeField(window, "resets_at")
		fraction := math.Max(0, pct/100)
		state := "allowed"
		if fraction >= 1 {
			state = "rejected"
			overall = "rejected"
		}
		prefix := "Anthropic-Ratelimit-Unified-" + w.name + "-"
		headers.Set(prefix+"Utilization", strconv.FormatFloat(fraction, 'f', -1, 64))
		headers.Set(prefix+"Status", state)
		if okReset {
			headers.Set(prefix+"Reset", strconv.FormatInt(resetAt.Unix(), 10))
			if state == "rejected" && resetAt.Unix() > latestReset {
				latestReset = resetAt.Unix()
			}
		}
	}
	if len(headers) == 0 {
		return nil, errors.New("claude usage has no five_hour/seven_day windows")
	}
	headers.Set("Anthropic-Ratelimit-Unified-Status", overall)
	if latestReset > 0 {
		headers.Set("Anthropic-Ratelimit-Unified-Reset", strconv.FormatInt(latestReset, 10))
	}
	return headers, nil
}

// CodexUsageToQuotaHeaders converts a /backend-api/wham/usage body into the
// X-Codex-* headers a Codex response would carry. Windows are classified by
// length (5h -> primary, weekly or monthly -> secondary), as the dashboard does.
func CodexUsageToQuotaHeaders(body []byte, now time.Time) (http.Header, error) {
	var usage map[string]any
	if err := json.Unmarshal(body, &usage); err != nil {
		return nil, fmt.Errorf("decode codex usage: %w", err)
	}
	rate, _ := firstMap(usage, "rate_limit", "rateLimit")
	if rate == nil {
		return nil, errors.New("codex usage has no rate_limit")
	}
	first, _ := firstMap(rate, "primary_window", "primaryWindow")
	second, _ := firstMap(rate, "secondary_window", "secondaryWindow")
	var fiveHour, weekly map[string]any
	fiveIdx, weekIdx := -1, -1
	for i, w := range []map[string]any{first, second} {
		if w == nil {
			continue
		}
		secs, _ := numberField(w, "limit_window_seconds", "limitWindowSeconds")
		switch {
		case secs == 18000 && fiveIdx < 0:
			fiveHour, fiveIdx = w, i
		case (secs == 604800 || (secs >= 2419200 && secs <= 2678400)) && weekIdx < 0:
			weekly, weekIdx = w, i
		}
	}
	if fiveIdx < 0 && first != nil && weekIdx != 0 {
		fiveHour = first
	}
	if weekIdx < 0 && second != nil && fiveIdx != 1 {
		weekly = second
	}
	headers := make(http.Header)
	if v, ok := rate["allowed"].(bool); ok {
		headers.Set("X-Codex-Allowed", strconv.FormatBool(v))
	}
	if v, ok := firstBool(rate, "limit_reached", "limitReached"); ok {
		headers.Set("X-Codex-Limit-Reached", strconv.FormatBool(v))
	}
	added := false
	for _, w := range []struct {
		name   string
		window map[string]any
	}{{"Primary", fiveHour}, {"Secondary", weekly}} {
		if w.window == nil {
			continue
		}
		used, okUsed := numberField(w.window, "used_percent", "usedPercent")
		if !okUsed {
			continue
		}
		prefix := "X-Codex-" + w.name + "-"
		headers.Set(prefix+"Used-Percent", strconv.FormatFloat(used, 'f', -1, 64))
		if secs, ok := numberField(w.window, "limit_window_seconds", "limitWindowSeconds"); ok && secs > 0 {
			headers.Set(prefix+"Window-Minutes", strconv.FormatInt(int64(secs/60), 10))
		}
		if at, ok := numberField(w.window, "reset_at", "resetAt"); ok && at > 0 {
			headers.Set(prefix+"Reset-At", strconv.FormatInt(int64(at), 10))
		} else if after, ok := numberField(w.window, "reset_after_seconds", "resetAfterSeconds"); ok && after >= 0 {
			headers.Set(prefix+"Reset-At", strconv.FormatInt(now.Add(time.Duration(after)*time.Second).Unix(), 10))
		}
		added = true
	}
	if !added {
		return nil, errors.New("codex usage has no usable windows")
	}
	if plan := stringField(usage, "plan_type"); plan != "" {
		headers.Set("X-Codex-Plan-Type", plan)
	}
	return headers, nil
}

func firstMap(m map[string]any, keys ...string) (map[string]any, bool) {
	for _, k := range keys {
		if v, ok := m[k].(map[string]any); ok {
			return v, true
		}
	}
	return nil, false
}

func firstBool(m map[string]any, keys ...string) (bool, bool) {
	for _, k := range keys {
		if v, ok := m[k].(bool); ok {
			return v, true
		}
	}
	return false, false
}

func numberField(m map[string]any, keys ...string) (float64, bool) {
	for _, k := range keys {
		switch v := m[k].(type) {
		case float64:
			return v, true
		case int64:
			return float64(v), true
		case int:
			return float64(v), true
		case json.Number:
			if f, err := v.Float64(); err == nil {
				return f, true
			}
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return f, true
			}
		}
	}
	return 0, false
}

func timeField(m map[string]any, key string) (time.Time, bool) {
	switch v := m[key].(type) {
	case string:
		if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(v)); err == nil {
			return t, true
		}
	case float64:
		if v > 0 {
			return time.Unix(int64(v), 0), true
		}
	}
	return time.Time{}, false
}

func stringField(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncateForError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

// UpstreamQuotaStatusFor returns the last poll result for one chained credential.
func (m *Manager) UpstreamQuotaStatusFor(id string) (UpstreamQuotaStatus, bool) {
	if m == nil {
		return UpstreamQuotaStatus{}, false
	}
	p := m.upstreamQuota()
	p.mu.Lock()
	defer p.mu.Unlock()
	if st := p.state[id]; st != nil {
		return *st, true
	}
	return UpstreamQuotaStatus{}, false
}

// IsUpstreamUsageCall reports whether a management api-call is one of the
// read-only usage requests a dashboard quota card makes for provider. Only
// these are forwarded to a chained proxy, so the upstream management key can
// never be used for anything but reading the account's usage.
func IsUpstreamUsageCall(provider, method, rawURL string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), http.MethodGet) {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	host, path := strings.ToLower(u.Host), strings.TrimRight(u.Path, "/")
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude":
		return host == "api.anthropic.com" && (path == "/api/oauth/usage" || path == "/api/oauth/profile")
	case "codex":
		return host == "chatgpt.com" && path == "/backend-api/wham/usage"
	}
	return false
}

// UpstreamAPICallResult mirrors the management api-call response.
type UpstreamAPICallResult struct {
	StatusCode int                 `json:"status_code"`
	Header     map[string][]string `json:"header"`
	Body       string              `json:"body"`
}

// ForwardUpstreamAPICall runs a usage api-call on the chained proxy for the
// account behind auth, using its quota-source management key. The header map
// is sent as is, so "$TOKEN$" is substituted by the upstream proxy with the
// real account token; it never reaches this process. Callers must check
// IsUpstreamUsageCall first.
func (m *Manager) ForwardUpstreamAPICall(ctx context.Context, auth *Auth, method, rawURL string, header map[string]string) (*UpstreamAPICallResult, error) {
	if m == nil || !HasUpstreamQuotaSource(auth) {
		return nil, errors.New("credential has no quota-source")
	}
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	if !IsUpstreamUsageCall(provider, method, rawURL) {
		return nil, errors.New("only usage reads are forwarded to a chained proxy")
	}
	p := m.upstreamQuota()
	base := strings.TrimRight(authAttribute(auth, AttributeQuotaSourceURL), "/")
	key := authAttribute(auth, AttributeQuotaSourceKey)
	index := ""
	if st, ok := m.UpstreamQuotaStatusFor(auth.ID); ok {
		index = st.UpstreamIndex
	}
	if index == "" {
		account, err := p.resolveAccount(ctx, base, key, provider, authAttribute(auth, AttributeQuotaSourceAuthIndex), authAttribute(auth, AttributeQuotaSourceEmail))
		if err != nil {
			return nil, err
		}
		index = account.index
	}
	call := map[string]any{"auth_index": index, "method": http.MethodGet, "url": rawURL, "header": header}
	var resp UpstreamAPICallResult
	if err := p.managementJSON(ctx, http.MethodPost, base+"/v8/management/requests/api-call", key, call, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// IsChainedProxyAuth reports whether auth is a config api-key credential that
// forwards to another proxy (normally another CLIProxyAPI, such as a phone)
// rather than to the provider's own API. Such credentials stand for a real
// subscription account on the far side, so the management API lists them next
// to the local OAuth accounts.
func IsChainedProxyAuth(auth *Auth) bool {
	if auth == nil || !IsConfigAPIKeyAuth(auth) {
		return false
	}
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	if provider != "claude" && provider != "codex" {
		return false
	}
	if HasUpstreamQuotaSource(auth) {
		return true
	}
	base := strings.TrimSpace(authAttribute(auth, "base_url"))
	if base == "" {
		return false
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, firstParty := range []string{"anthropic.com", "openai.com", "chatgpt.com"} {
		if host == firstParty || strings.HasSuffix(host, "."+firstParty) {
			return false
		}
	}
	return true
}

// ChainedProxyDisabled reports whether a chained credential is switched off in
// config. Config api keys have no disabled flag; the management API disables
// them by excluding every model ("*").
func ChainedProxyDisabled(auth *Auth) bool {
	if auth == nil {
		return false
	}
	if auth.Disabled || auth.Status == StatusDisabled {
		return true
	}
	for _, model := range strings.Split(authAttribute(auth, "excluded_models"), ",") {
		if strings.TrimSpace(model) == "*" {
			return true
		}
	}
	return false
}

package synthesizer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// StableIDGenerator generates stable, deterministic IDs for auth entries.
// It uses SHA256 hashing with collision handling via counters.
// It is not safe for concurrent use.
type StableIDGenerator struct {
	counters map[string]int
}

// NewStableIDGenerator creates a new StableIDGenerator instance.
func NewStableIDGenerator() *StableIDGenerator {
	return &StableIDGenerator{counters: make(map[string]int)}
}

// Next generates a stable ID based on the kind and parts.
// Returns the full ID (kind:hash) and the short hash portion.
func (g *StableIDGenerator) Next(kind string, parts ...string) (string, string) {
	if g == nil {
		return kind + ":000000000000", "000000000000"
	}
	hasher := sha256.New()
	hasher.Write([]byte(kind))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		hasher.Write([]byte{0})
		hasher.Write([]byte(trimmed))
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if len(digest) < 12 {
		digest = fmt.Sprintf("%012s", digest)
	}
	short := digest[:12]
	key := kind + ":" + short
	index := g.counters[key]
	g.counters[key] = index + 1
	if index > 0 {
		short = fmt.Sprintf("%s-%d", short, index)
	}
	return fmt.Sprintf("%s:%s", kind, short), short
}

// ApplyAuthExcludedModelsMeta stores only the credential's own exclusions.
func ApplyAuthExcludedModelsMeta(auth *coreauth.Auth, perKey []string, authKind string) {
	sdkauth.ApplyAuthExcludedModelsMeta(auth, perKey, authKind)
}

// addRequestRetryToMetadata copies a per-credential request-retry override into metadata.
// Nil or negative values are treated as unset and are not written.
func addRequestRetryToMetadata(requestRetry *int, metadata map[string]any) {
	if requestRetry == nil || *requestRetry < 0 || metadata == nil {
		return
	}
	metadata["request_retry"] = *requestRetry
}

// addRequestScopedErrorsToMetadata copies per-credential request-scoped error rules into metadata.
func addRequestScopedErrorsToMetadata(rules []config.RequestScopedErrorRule, metadata map[string]any) {
	if len(rules) == 0 || metadata == nil {
		return
	}
	metadata["request_scoped_errors"] = rules
}

// addSubscriptionToAuth copies the display-only subscription dates of a config
// api-keys entry onto the synthesized auth's metadata (fork).
func addSubscriptionToAuth(renewsAt, period, endsAt string, metadata map[string]any) {
	if metadata == nil {
		return
	}
	for key, raw := range map[string]string{
		coreauth.SubscriptionRenewsAtMetadataKey: renewsAt,
		coreauth.SubscriptionEndsAtMetadataKey:   endsAt,
	} {
		if v, remove, err := coreauth.NormalizeSubscriptionDate(raw); err == nil && !remove {
			metadata[key] = v
		}
	}
	if v, remove, err := coreauth.NormalizeSubscriptionPeriod(period); err == nil && !remove {
		metadata[coreauth.SubscriptionPeriodMetadataKey] = v
	}
}

// addConfigHeadersToAttrs adds header configuration to auth attributes.
// Headers are prefixed with "header:" in the attributes map.
// addUpstreamQuotaToAuth carries the chained-credential quota settings
// (weekly-cap, quota-source) from config onto a synthesized api-key auth.
func addUpstreamQuotaToAuth(weeklyCap float64, src *config.UpstreamQuotaSource, baseURL string, attrs map[string]string, metadata map[string]any, pacingCurve ...[][]float64) {
	if weeklyCap > 0 && metadata != nil {
		metadata[coreauth.WeeklyCapMetadataKey] = weeklyCap
	}
	if len(pacingCurve) > 0 && len(pacingCurve[0]) > 0 && metadata != nil {
		if curve, err := coreauth.ParsePacingCurve(pacingCurve[0]); err == nil {
			metadata[coreauth.PacingCurveMetadataKey] = curve.Pairs()
		}
	}
	if src == nil || attrs == nil {
		return
	}
	key := strings.TrimSpace(src.ManagementKey)
	if key == "" {
		return
	}
	mgmtURL := strings.TrimRight(strings.TrimSpace(src.ManagementURL), "/")
	if mgmtURL == "" {
		if parsed, err := url.Parse(strings.TrimSpace(baseURL)); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			mgmtURL = parsed.Scheme + "://" + parsed.Host
		}
	}
	if mgmtURL == "" {
		return
	}
	attrs[coreauth.AttributeQuotaSourceURL] = mgmtURL
	attrs[coreauth.AttributeQuotaSourceKey] = key
	if v := strings.TrimSpace(src.AuthIndex); v != "" {
		attrs[coreauth.AttributeQuotaSourceAuthIndex] = v
	}
	if v := strings.TrimSpace(src.Email); v != "" {
		attrs[coreauth.AttributeQuotaSourceEmail] = v
	}
}

func addConfigHeadersToAttrs(headers map[string]string, attrs map[string]string) {
	if len(headers) == 0 || attrs == nil {
		return
	}
	for hk, hv := range headers {
		key := strings.TrimSpace(hk)
		val := strings.TrimSpace(hv)
		if key == "" || val == "" {
			continue
		}
		attrs["header:"+key] = val
	}
}

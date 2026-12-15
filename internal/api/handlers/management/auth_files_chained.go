package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/credentialweight"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

// Chained proxy credentials are config api keys whose base-url is another
// CLIProxyAPI (a phone, say). Each stands for a real subscription account on
// the far side, so the auth-files listing shows them next to the local OAuth
// accounts and the same PATCH edits their weekly cap, priority, weight and
// enabled state. Those edits are written to the matching api-keys entry in
// config.yaml (backed up first) and hot-applied. The credential itself lives in
// config, so it cannot be downloaded or deleted as a file.

var errChainedCredential = errors.New("chained proxy credentials live in config.yaml api-keys; edit or remove them there")

// chainedPatchableFields lists the auth-file fields a chained credential accepts.
var chainedPatchableFields = map[string]bool{
	coreauth.WeeklyCapMetadataKey:            true,
	coreauth.PacingCurveMetadataKey:          true,
	"priority":                               true,
	coreauth.AttributeWeight:                 true,
	"disabled":                               true,
	coreauth.SubscriptionRenewsAtMetadataKey: true,
	coreauth.SubscriptionPeriodMetadataKey:   true,
	coreauth.SubscriptionEndsAtMetadataKey:   true,
}

func (h *Handler) chainedAuthFileEntry(auth *coreauth.Auth, quota authFileQuotaContext) gin.H {
	auth.EnsureIndex()
	now := time.Now()
	_, status, statusMessage, nextRetryAfter := reconcileAuthFileCooldownState(auth, now.UTC())
	disabled := coreauth.ChainedProxyDisabled(auth)
	if disabled {
		status = coreauth.StatusDisabled
	}
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	baseURL := strings.TrimSpace(authAttribute(auth, "base_url"))
	entry := gin.H{
		"id":             auth.ID,
		"auth_index":     auth.Index,
		"name":           auth.ID,
		"type":           provider,
		"provider":       provider,
		"label":          chainedLabel(auth),
		"status":         status,
		"status_message": statusMessage,
		"disabled":       disabled,
		"unavailable":    auth.Unavailable && !disabled,
		"runtime_only":   false,
		"source":         "api-key",
		"chained":        true,
		"account_type":   "chained",
		"prefix":         auth.Prefix,
		"base_url":       baseURL,
		"quota_source":   coreauth.HasUpstreamQuotaSource(auth),
		"size":           int64(0),
		"success":        auth.Success,
		"failed":         auth.Failed,
	}
	entry["recent_requests"] = auth.RecentRequestsSnapshot(now)
	entry["quota"] = quotaObservationPayloadForProvider(auth.Provider, auth.Quota)
	if modelQuotas := modelQuotaObservationPayload(auth.Provider, auth.ModelStates); len(modelQuotas) > 0 {
		entry["model_quotas"] = modelQuotas
	}
	email := strings.TrimSpace(authAttribute(auth, coreauth.AttributeQuotaSourceEmail))
	if h.authManager != nil {
		if poll, ok := h.authManager.UpstreamQuotaStatusFor(auth.ID); ok {
			if poll.UpstreamEmail != "" {
				email = poll.UpstreamEmail
			}
			entry["upstream_auth_index"] = poll.UpstreamIndex
			entry["upstream_status"] = poll.UpstreamStatus
			if !poll.LastSuccessAt.IsZero() {
				entry["upstream_last_success_at"] = poll.LastSuccessAt
			}
			if poll.LastError != "" {
				entry["upstream_error"] = poll.LastError
			}
		}
	}
	if email != "" {
		entry["email"] = email
		entry["account"] = email
	}
	entry["note"] = "Chained via " + chainedHost(baseURL)
	if p, err := strconv.Atoi(strings.TrimSpace(authAttribute(auth, "priority"))); err == nil {
		entry["priority"] = p
	}
	if weight, ok := authWeightValue(auth); ok {
		entry[coreauth.AttributeWeight] = weight
	}
	if capInfo := coreauth.WeeklyCapStatus(auth, now); capInfo.Cap > 0 {
		entry[coreauth.WeeklyCapMetadataKey] = capInfo.Cap
		entry["weekly_cap_blocked"] = capInfo.Blocked
		if capInfo.Blocked && !capInfo.Until.IsZero() {
			entry["weekly_cap_until"] = capInfo.Until.UTC().Format(time.RFC3339)
		}
	}
	h.pacingAuthFileFields(auth, entry)
	h.subscriptionAuthFileFields(auth, entry)
	if !auth.CreatedAt.IsZero() {
		entry["created_at"] = auth.CreatedAt
	}
	if !auth.UpdatedAt.IsZero() {
		entry["modtime"] = auth.UpdatedAt
		entry["updated_at"] = auth.UpdatedAt
	}
	if !nextRetryAfter.IsZero() {
		entry["next_retry_after"] = nextRetryAfter
	}
	if quota.v8 {
		entry["requires_sign_in"] = false
	}
	return entry
}

func chainedHost(baseURL string) string {
	if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
		return u.Host
	}
	return baseURL
}

func chainedLabel(auth *coreauth.Auth) string {
	host := chainedHost(strings.TrimSpace(authAttribute(auth, "base_url")))
	if prefix := strings.TrimSpace(auth.Prefix); prefix != "" {
		return prefix + " (" + host + ")"
	}
	return host
}

// patchChainedCredential applies auth-file field edits to the config api-keys
// entry behind a chained credential and hot-applies the saved config.
func (h *Handler) patchChainedCredential(ctx context.Context, auth *coreauth.Auth, fields map[string]any) (int, error) {
	if len(fields) == 0 {
		return http.StatusBadRequest, errors.New("no fields to update")
	}
	for key := range fields {
		if !chainedPatchableFields[key] {
			return http.StatusBadRequest, fmt.Errorf("chained proxy credentials accept only weekly_cap, pacing_curve, priority, weight, disabled and subscription_*; edit %s in config.yaml api-keys", key)
		}
	}
	if strings.TrimSpace(h.configFilePath) == "" {
		return http.StatusServiceUnavailable, errors.New("config file path unavailable")
	}

	h.mu.Lock()
	onDisk, errRead := config.ReadConfigFileSnapshot(h.configFilePath)
	if errRead != nil {
		h.mu.Unlock()
		return http.StatusInternalServerError, fmt.Errorf("read config: %w", errRead)
	}
	original := onDisk.Bytes()
	doc, errDoc := config.DecodeFirstConfigDocument(original)
	if errDoc != nil || len(doc.Content) == 0 {
		h.mu.Unlock()
		return http.StatusInternalServerError, errors.New("config is not valid YAML")
	}
	target, errFind := findChainedConfigEntry(doc.Content[0], auth)
	if errFind != nil {
		h.mu.Unlock()
		return http.StatusConflict, errFind
	}
	if errApply := applyChainedConfigFields(target, fields); errApply != nil {
		h.mu.Unlock()
		return http.StatusBadRequest, errApply
	}
	config.NormalizeCollectionNodeStyles(doc.Content[0])
	data, errEncode := config.ReplaceFirstConfigDocument(original, doc)
	if errEncode != nil {
		h.mu.Unlock()
		return http.StatusInternalServerError, errEncode
	}
	next, errParse := config.ParseConfigBytes(data)
	if errParse != nil {
		h.mu.Unlock()
		return http.StatusUnprocessableEntity, fmt.Errorf("edited config is invalid: %w", errParse)
	}
	if errValidate := config.ValidateV8Config(data); errValidate != nil {
		h.mu.Unlock()
		return http.StatusUnprocessableEntity, fmt.Errorf("edited config is invalid: %w", errValidate)
	}
	backup := fmt.Sprintf("%s.bak-chained-%s", h.configFilePath, time.Now().Format("20060102-150405.000"))
	if errBackup := os.WriteFile(backup, original, 0o600); errBackup != nil {
		h.mu.Unlock()
		return http.StatusInternalServerError, fmt.Errorf("back up config: %w", errBackup)
	}
	saved, errSave := config.WriteConfigFileCAS(h.configFilePath, onDisk, data)
	if errSave != nil {
		h.mu.Unlock()
		if errors.Is(errSave, config.ErrConfigFileChanged) {
			return http.StatusConflict, errors.New("config changed while saving; retry")
		}
		return http.StatusInternalServerError, fmt.Errorf("write config: %w", errSave)
	}
	if h.cfg != nil {
		next.Home = h.cfg.Home
	}
	next.SourceHash = saved.SourceHash()
	h.cfg = next
	snapshot := h.reloadSnapshotConfigLocked()
	h.mu.Unlock()

	log.Infof("management: updated chained credential %s in config (backup %s)", auth.ID, backup)
	h.reloadConfigAfterManagementSave(context.WithoutCancel(ctx), snapshot)
	if manager := h.authManager; manager != nil && coreauth.HasUpstreamQuotaSource(auth) {
		// Re-synthesized config credentials start without a quota snapshot.
		go manager.RefreshUpstreamQuotas(context.Background())
	}
	return http.StatusOK, nil
}

// chainedConfigTarget is the YAML location of one chained credential: the
// api-keys group and, inside it, the key entry. In a legacy flat layout both
// point at the same mapping.
type chainedConfigTarget struct {
	group *yaml.Node
	key   *yaml.Node
	// single reports a group with exactly one key, where group-level fields
	// apply only to this credential.
	single bool
}

// findChainedConfigEntry locates the config entry by base-url, api-key and
// prefix, the fields that identify a config credential.
func findChainedConfigEntry(root *yaml.Node, auth *coreauth.Auth) (*chainedConfigTarget, error) {
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	wantBase := strings.TrimSpace(authAttribute(auth, "base_url"))
	wantKey := strings.TrimSpace(authAttribute(auth, "api_key"))
	wantPrefix := strings.Trim(strings.TrimSpace(auth.Prefix), "/")
	var matches []*chainedConfigTarget
	consider := func(group, key *yaml.Node, single bool) {
		base := yamlMapScalar(key, "base-url")
		if base == "" {
			base = yamlMapScalar(group, "base-url")
		}
		prefix := yamlMapScalar(key, "prefix")
		if prefix == "" && key != group {
			prefix = yamlMapScalar(group, "prefix")
		}
		if base == wantBase && yamlMapScalar(key, "api-key") == wantKey && strings.Trim(prefix, "/") == wantPrefix {
			matches = append(matches, &chainedConfigTarget{group: group, key: key, single: single})
		}
	}
	if groups := configV8Node(root, []string{"api-keys", provider}); groups != nil && groups.Kind == yaml.SequenceNode {
		for _, group := range groups.Content {
			keys := configV8Node(group, []string{"keys"})
			if group.Kind != yaml.MappingNode || keys == nil || keys.Kind != yaml.SequenceNode {
				continue
			}
			for _, key := range keys.Content {
				if key.Kind == yaml.MappingNode {
					consider(group, key, len(keys.Content) == 1)
				}
			}
		}
	}
	if legacy := configV8Node(root, []string{provider + "-api-key"}); legacy != nil && legacy.Kind == yaml.SequenceNode {
		for _, entry := range legacy.Content {
			if entry.Kind == yaml.MappingNode {
				consider(entry, entry, true)
			}
		}
	}
	switch len(matches) {
	case 0:
		return nil, errors.New("no api-keys entry in config.yaml matches this chained credential")
	case 1:
		return matches[0], nil
	default:
		return nil, fmt.Errorf("%d api-keys entries in config.yaml match this chained credential", len(matches))
	}
}

// fieldOwner returns the mapping that should hold field: the key when it
// already sets the field or shares its group with other keys, otherwise the
// group, where hand-written configs keep per-proxy settings.
func (t *chainedConfigTarget) fieldOwner(field string) *yaml.Node {
	if t.key == t.group || configV8Node(t.key, []string{field}) != nil || !t.single {
		return t.key
	}
	return t.group
}

func applyChainedConfigFields(t *chainedConfigTarget, fields map[string]any) error {
	for key, value := range fields {
		switch key {
		case coreauth.WeeklyCapMetadataKey:
			capValue, remove, ok := coreauth.NormalizeWeeklyCapValue(value)
			if !ok {
				return errors.New("weekly_cap must be a fraction (0.95), a percentage (95 or \"95%\"), or null to remove it")
			}
			owner := t.fieldOwner("weekly-cap")
			if remove {
				deleteMapKey(owner, "weekly-cap")
				if owner != t.group {
					deleteMapKey(t.group, "weekly-cap")
				}
				continue
			}
			setMapNumber(owner, "weekly-cap", strconv.FormatFloat(capValue, 'f', -1, 64), "!!float")
		case coreauth.SubscriptionRenewsAtMetadataKey, coreauth.SubscriptionEndsAtMetadataKey, coreauth.SubscriptionPeriodMetadataKey:
			yamlKey := strings.ReplaceAll(key, "_", "-")
			var text string
			var remove bool
			var errValue error
			if key == coreauth.SubscriptionPeriodMetadataKey {
				text, remove, errValue = coreauth.NormalizeSubscriptionPeriod(value)
			} else {
				text, remove, errValue = coreauth.NormalizeSubscriptionDate(value)
				if errValue != nil {
					errValue = fmt.Errorf("%s: %w", key, errValue)
				}
			}
			if errValue != nil {
				return errValue
			}
			owner := t.fieldOwner(yamlKey)
			if remove {
				deleteMapKey(owner, yamlKey)
				if owner != t.group {
					deleteMapKey(t.group, yamlKey)
				}
				continue
			}
			setMapScalar(owner, yamlKey, text)
		case coreauth.PacingCurveMetadataKey:
			owner := t.fieldOwner("pacing-curve")
			if value == nil {
				deleteMapKey(owner, "pacing-curve")
				if owner != t.group {
					deleteMapKey(t.group, "pacing-curve")
				}
				continue
			}
			curve, errCurve := coreauth.ParsePacingCurve(value)
			if errCurve != nil {
				return fmt.Errorf("pacing_curve must be [[day, fraction], ...] or null to remove it: %w", errCurve)
			}
			setMapNode(owner, "pacing-curve", pacingCurveYAMLNode(curve))
		case "priority":
			owner := t.fieldOwner("priority")
			if value == nil {
				deleteMapKey(owner, "priority")
				continue
			}
			priority, ok := authFileIntValue(value)
			if !ok {
				return errors.New("priority must be an integer or null")
			}
			if priority == 0 {
				deleteMapKey(owner, "priority")
				if owner != t.group {
					deleteMapKey(t.group, "priority")
				}
				continue
			}
			setMapNumber(owner, "priority", strconv.Itoa(priority), "!!int")
		case coreauth.AttributeWeight:
			// Weight is a per-key field in the v8 layout.
			if value == nil {
				deleteMapKey(t.key, "weight")
				continue
			}
			if _, isNumber := value.(json.Number); !isNumber {
				return errors.New("weight must be an integer")
			}
			weight, errWeight := credentialweight.ParseValue(value)
			if errWeight != nil {
				return errWeight
			}
			setMapNumber(t.key, "weight", strconv.FormatInt(weight, 10), "!!int")
		case "disabled":
			disabled, ok := authFileBoolValue(value)
			if !ok {
				return errors.New("disabled must be a boolean")
			}
			setChainedExcludedAll(t, disabled)
		}
	}
	return nil
}

// setChainedExcludedAll disables a config credential the way the management
// status toggle does: by excluding every model ("*").
func setChainedExcludedAll(t *chainedConfigTarget, disable bool) {
	owner := t.fieldOwner("excluded-models")
	var models []string
	if list := configV8Node(owner, []string{"excluded-models"}); list != nil && list.Kind == yaml.SequenceNode {
		for _, item := range list.Content {
			models = append(models, item.Value)
		}
	}
	models = setConfigAPIKeyExcludedAll(models, disable)
	if len(models) == 0 {
		deleteMapKey(owner, "excluded-models")
		return
	}
	list := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, model := range models {
		list.Content = append(list.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: model, Style: yaml.DoubleQuotedStyle})
	}
	for i := 0; i+1 < len(owner.Content); i += 2 {
		if owner.Content[i].Value == "excluded-models" {
			list.HeadComment, list.LineComment = owner.Content[i+1].HeadComment, owner.Content[i+1].LineComment
			owner.Content[i+1] = list
			return
		}
	}
	owner.Content = append(owner.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "excluded-models"}, list)
}

func setMapNumber(mapping *yaml.Node, key, value, tag string) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			node := mapping.Content[i+1]
			node.Kind, node.Tag, node.Value, node.Style = yaml.ScalarNode, tag, value, 0
			node.Content = nil
			return
		}
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value},
	)
}

// setMapNode sets key to an arbitrary YAML node.
func setMapNode(mapping *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

// pacingCurveYAMLNode renders a curve as a flow list: [[0, 0], [3, 0.6], [7, 1]].
func pacingCurveYAMLNode(curve coreauth.PacingCurve) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, pair := range curve.Pairs() {
		row := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
		for _, v := range pair {
			tag := "!!float"
			if v == float64(int64(v)) {
				tag = "!!int"
			}
			row.Content = append(row.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: strconv.FormatFloat(v, 'f', -1, 64)})
		}
		seq.Content = append(seq.Content, row)
	}
	return seq
}

// decodeChainedPatchFields turns a PATCH /auth-files/fields body into plain
// values for patchChainedCredential.
func decodeChainedPatchFields(req map[string]json.RawMessage) (map[string]any, error) {
	out := make(map[string]any, len(req))
	for key, raw := range req {
		value, err := decodeAuthFileFieldValue(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid field %s", key)
		}
		out[strings.TrimSpace(key)] = value
	}
	return out, nil
}

// forwardChainedAPICall serves a dashboard quota-card api-call for a chained
// credential by running it on the chained proxy, against the real account.
// It reports false when the call is not one it handles.
func (h *Handler) forwardChainedAPICall(c *gin.Context, auth *coreauth.Auth, body apiCallRequest) bool {
	if h == nil || h.authManager == nil || !coreauth.IsChainedProxyAuth(auth) {
		return false
	}
	if !coreauth.IsUpstreamUsageCall(auth.Provider, body.Method, body.URL) || strings.TrimSpace(body.Data) != "" || strings.TrimSpace(body.ProxyURL) != "" {
		// $TOKEN$ would be this hub's client key for the far proxy, which must
		// never be sent to a third-party URL. Calls without it run locally.
		if apiCallUsesToken(body) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "a chained proxy credential only supports usage reads (GET oauth/usage or profile); other calls must be made on the chained proxy itself"})
			return true
		}
		return false
	}
	if !coreauth.HasUpstreamQuotaSource(auth) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "chained credential has no quota-source; add one to its api-keys entry to read the account's usage"})
		return true
	}
	resp, err := h.authManager.ForwardUpstreamAPICall(c.Request.Context(), auth, body.Method, body.URL, body.Header)
	if err != nil {
		log.WithError(err).Debug("management APICall forward to chained proxy failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "chained proxy usage request failed: " + truncateChainedError(err.Error())})
		return true
	}
	c.JSON(http.StatusOK, apiCallResponse{StatusCode: resp.StatusCode, Header: resp.Header, Body: resp.Body})
	return true
}

func apiCallUsesToken(body apiCallRequest) bool {
	if strings.Contains(body.Data, "$TOKEN$") {
		return true
	}
	for _, value := range body.Header {
		if strings.Contains(value, "$TOKEN$") {
			return true
		}
	}
	return false
}

func truncateChainedError(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

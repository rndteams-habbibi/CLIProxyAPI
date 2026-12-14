package management

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/watcher/synthesizer"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const chainedTestYAML = `config-version: 8
# hub config
api-keys:
  claude:
    - base-url: "http://phone.invalid:8317"
      name: "phone-a" # keep this comment
      prefix: "pa"
      weekly-cap: 0.95
      quota-source:
        management-key: "mgmt-a"
        email: "a@example.com"
      keys:
        - api-key: "sk-a"
    - base-url: "http://phone-b.invalid:8317"
      keys:
        - api-key: "sk-b"
      name: "phone-b"
      prefix: "pb"
      priority: 10
      excluded-models:
        - "*"
    - base-url: "https://api.anthropic.com"
      name: "direct"
      keys:
        - api-key: "sk-direct"
`

// chainedTestHandler loads yaml from a temp config and registers the
// credentials the config synthesizer produces, as the running service does.
func chainedTestHandler(t *testing.T, yaml string) (*Handler, string, map[string]*coreauth.Auth) {
	t.Helper()
	t.Setenv("MANAGEMENT_PASSWORD", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AuthDir = dir
	manager := coreauth.NewManager(nil, nil, nil)
	byPrefix := registerConfigAuths(t, manager, cfg)
	h := NewHandler(cfg, path, manager)
	h.SetConfigReloadHook(func(_ context.Context, next *config.Config) {
		registerConfigAuths(t, manager, next)
	})
	return h, path, byPrefix
}

func registerConfigAuths(t *testing.T, manager *coreauth.Manager, cfg *config.Config) map[string]*coreauth.Auth {
	t.Helper()
	auths, err := synthesizer.NewConfigSynthesizer().Synthesize(&synthesizer.SynthesisContext{
		Config: cfg, Now: time.Now(), IDGenerator: synthesizer.NewStableIDGenerator(),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*coreauth.Auth{}
	for _, a := range auths {
		if existing, ok := manager.GetByID(a.ID); ok && existing != nil {
			if _, err := manager.Update(context.Background(), a); err != nil {
				t.Fatal(err)
			}
		} else if _, err := manager.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		out[a.Prefix] = a
	}
	return out
}

func serveManagement(h *Handler, method, path, body string, handle func(*Handler, *gin.Context)) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	ctx.Request = httptest.NewRequest(method, path, reader)
	if body != "" {
		ctx.Request.Header.Set("Content-Type", "application/json")
	}
	handle(h, ctx)
	return rec
}

func listedFiles(t *testing.T, h *Handler) map[string]map[string]any {
	t.Helper()
	rec := serveManagement(h, http.MethodGet, "/v0/management/auth-files", "", (*Handler).ListAuthFiles)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Files []map[string]any `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, f := range resp.Files {
		out[f["prefix"].(string)] = f
	}
	return out
}

func TestListAuthFiles_IncludesChainedProxyCredentials(t *testing.T) {
	h, _, auths := chainedTestHandler(t, chainedTestYAML)
	files := listedFiles(t, h)
	if len(files) != 2 {
		t.Fatalf("want the two chained credentials, got %v", files)
	}
	a := files["pa"]
	if a["chained"] != true || a["source"] != "api-key" || a["account_type"] != "chained" || a["provider"] != "claude" {
		t.Fatalf("entry a = %v", a)
	}
	if a["email"] != "a@example.com" || a["weekly_cap"] != 0.95 || a["disabled"] != false || a["base_url"] != "http://phone.invalid:8317" {
		t.Fatalf("entry a = %v", a)
	}
	if a["auth_index"] != auths["pa"].EnsureIndex() || a["name"] != auths["pa"].ID {
		t.Fatalf("entry a identity = %v", a)
	}
	b := files["pb"]
	if b["disabled"] != true || b["status"] != string(coreauth.StatusDisabled) || b["priority"] != float64(10) {
		t.Fatalf("entry b = %v", b)
	}
	if _, ok := b["email"]; ok {
		t.Fatalf("no quota-source: no email expected, got %v", b["email"])
	}
}

func TestPatchAuthFileFields_ChainedPersistsToConfig(t *testing.T) {
	h, path, auths := chainedTestHandler(t, chainedTestYAML)
	before, _ := os.ReadFile(path)
	name := auths["pa"].ID
	body := `{"name":"` + name + `","weekly_cap":90,"priority":5}`
	if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/fields", body, (*Handler).PatchAuthFileFields); rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}
	raw, _ := os.ReadFile(path)
	text := string(raw)
	for _, want := range []string{"weekly-cap: 0.9\n", "priority: 5\n", "# keep this comment", "# hub config", `name: "phone-a"`, `name: "phone-b"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("config missing %q:\n%s", want, text)
		}
	}
	backups, _ := filepath.Glob(path + ".bak-chained-*")
	if len(backups) != 1 {
		t.Fatalf("backups = %v", backups)
	}
	if orig, _ := os.ReadFile(backups[0]); string(orig) != string(before) {
		t.Fatal("backup is not the original config")
	}
	// Hot-applied: the re-synthesized credential carries the new values.
	files := listedFiles(t, h)
	if files["pa"]["weekly_cap"] != 0.9 || files["pa"]["priority"] != float64(5) {
		t.Fatalf("not hot-applied: %v", files["pa"])
	}

	// Enable the disabled phone, then remove the cap and priority again.
	nameB := auths["pb"].ID
	if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/fields", `{"name":"`+nameB+`","disabled":false}`, (*Handler).PatchAuthFileFields); rec.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
	}
	if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/fields", `{"name":"`+name+`","weekly_cap":null,"priority":0}`, (*Handler).PatchAuthFileFields); rec.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body.String())
	}
	raw, _ = os.ReadFile(path)
	text = string(raw)
	if strings.Contains(text, "weekly-cap") || strings.Contains(text, "priority: 5") || strings.Contains(text, `"*"`) {
		t.Fatalf("fields not removed:\n%s", text)
	}
	if !strings.Contains(text, "priority: 10") {
		t.Fatalf("other group changed:\n%s", text)
	}
	files = listedFiles(t, h)
	if files["pb"]["disabled"] != false {
		t.Fatalf("pb still disabled: %v", files["pb"])
	}
	if cfg, err := config.LoadConfig(path); err != nil || len(cfg.ClaudeKey) != 3 {
		t.Fatalf("saved config does not load: %v", err)
	}
}

func TestPatchAuthFileStatus_ChainedTogglesExcludedModels(t *testing.T) {
	h, path, auths := chainedTestHandler(t, chainedTestYAML)
	body := `{"name":"` + auths["pa"].ID + `","disabled":true}`
	if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/status", body, (*Handler).PatchAuthFileStatus); rec.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `name: "phone-a"`) || strings.Count(string(raw), `- "*"`) != 2 {
		t.Fatalf("expected a second excluded \"*\" and the group name kept:\n%s", raw)
	}
	if listedFiles(t, h)["pa"]["disabled"] != true {
		t.Fatal("pa not disabled")
	}
}

func TestPatchAuthFileFields_ChainedRejectsOtherFields(t *testing.T) {
	h, path, auths := chainedTestHandler(t, chainedTestYAML)
	before, _ := os.ReadFile(path)
	for _, body := range []string{
		`{"name":"` + auths["pa"].ID + `","prefix":"zz"}`,
		`{"name":"` + auths["pa"].ID + `","weekly_cap":"lots"}`,
		`{"name":"` + auths["pa"].ID + `","request_retry":2}`,
	} {
		if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/fields", body, (*Handler).PatchAuthFileFields); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d %s", body, rec.Code, rec.Body.String())
		}
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(before) {
		t.Fatal("config changed by a rejected patch")
	}
}

func TestDeleteAndDownload_ChainedRefused(t *testing.T) {
	h, path, auths := chainedTestHandler(t, chainedTestYAML)
	before, _ := os.ReadFile(path)
	name := auths["pa"].ID
	if rec := serveManagement(h, http.MethodDelete, "/v0/management/auth-files?name="+name, "", (*Handler).DeleteAuthFile); rec.Code != http.StatusConflict {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := serveManagement(h, http.MethodGet, "/v0/management/auth-files/download?name="+name, "", (*Handler).DownloadAuthFile); rec.Code != http.StatusConflict {
		t.Fatalf("download: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := h.authManager.GetByID(name); !ok {
		t.Fatal("credential removed")
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(before) {
		t.Fatal("config changed")
	}
}

func TestAPICall_ChainedForwardsUsageReadsOnly(t *testing.T) {
	var gotCall map[string]any
	var calls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mgmt-a" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v8/management/credentials":
			_, _ = io.WriteString(w, `{"files":[{"auth_index":"up-1","provider":"claude","email":"a@example.com"}]}`)
		case "/v8/management/requests/api-call":
			calls++
			_ = json.NewDecoder(r.Body).Decode(&gotCall)
			_, _ = io.WriteString(w, `{"status_code":200,"header":{"Content-Type":["application/json"]},"body":"{\"five_hour\":{\"utilization\":12}}"}`)
		}
	}))
	defer upstream.Close()
	yaml := strings.Replace(chainedTestYAML, "http://phone.invalid:8317", upstream.URL, 1)
	h, _, auths := chainedTestHandler(t, yaml)
	index := auths["pa"].EnsureIndex()

	call := func(body string) *httptest.ResponseRecorder {
		return serveManagement(h, http.MethodPost, "/v0/management/api-call", body, (*Handler).APICall)
	}
	rec := call(`{"auth_index":"` + index + `","method":"GET","url":"https://api.anthropic.com/api/oauth/usage","header":{"Authorization":"Bearer $TOKEN$"}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `five_hour`) {
		t.Fatalf("usage: %d %s", rec.Code, rec.Body.String())
	}
	if gotCall["auth_index"] != "up-1" || gotCall["url"] != "https://api.anthropic.com/api/oauth/usage" {
		t.Fatalf("forwarded call = %v", gotCall)
	}
	if hdr, _ := gotCall["header"].(map[string]any); hdr["Authorization"] != "Bearer $TOKEN$" {
		t.Fatalf("the hub must not substitute its own key into a forwarded call: %v", hdr)
	}
	// Anything but a usage read is neither forwarded nor run locally with the
	// hub's client key for the phone substituted into $TOKEN$.
	rec = call(`{"auth_index":"` + index + `","method":"POST","url":"https://api.anthropic.com/api/organizations/x/reset_rate_limits","header":{"Authorization":"Bearer $TOKEN$"},"data":"{}"}`)
	if calls != 1 || rec.Code != http.StatusBadRequest {
		t.Fatalf("non-usage call: calls=%d status %d %s", calls, rec.Code, rec.Body.String())
	}
	// Without quota-source the hub explains instead of leaking its client key.
	rec = call(`{"auth_index":"` + auths["pb"].EnsureIndex() + `","method":"GET","url":"https://api.anthropic.com/api/oauth/usage","header":{"Authorization":"Bearer $TOKEN$"}}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "quota-source") {
		t.Fatalf("no quota-source: %d %s", rec.Code, rec.Body.String())
	}
}

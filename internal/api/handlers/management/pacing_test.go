package management

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestPatchAuthFileFields_ChainedPacingCurvePersistsToConfig(t *testing.T) {
	h, path, auths := chainedTestHandler(t, chainedTestYAML)
	name := auths["pa"].ID
	body := `{"name":"` + name + `","pacing_curve":[[2,50],[7,100]]}`
	if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/fields", body, (*Handler).PatchAuthFileFields); rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "pacing-curve:") || !strings.Contains(string(raw), "# keep this comment") {
		t.Fatalf("config after patch:\n%s", raw)
	}
	got, _ := h.authManager.GetByID(name)
	if info := coreauth.PacingStatus(got, "", time.Now(), coreauth.DefaultPacingConfig()); !info.CurveOverride || info.Curve.At(2) != 0.5 {
		t.Fatalf("re-synthesized credential has no override: %+v", got.Metadata)
	}
	if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/fields", `{"name":"`+name+`","pacing_curve":[[3,0.6],[5,0.2]]}`, (*Handler).PatchAuthFileFields); rec.Code != http.StatusBadRequest {
		t.Fatalf("decreasing curve: %d %s", rec.Code, rec.Body.String())
	}
	if rec := serveManagement(h, http.MethodPatch, "/v0/management/auth-files/fields", `{"name":"`+name+`","pacing_curve":null}`, (*Handler).PatchAuthFileFields); rec.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body.String())
	}
	raw, _ = os.ReadFile(path)
	if strings.Contains(string(raw), "pacing-curve") {
		t.Fatalf("pacing-curve not removed:\n%s", raw)
	}
}

func TestGetPacing_RanksCredentials(t *testing.T) {
	h, _, auths := chainedTestHandler(t, chainedTestYAML)
	manager := h.authManager
	h.authManager.SetSelector(coreauth.NewSessionAffinitySelector(coreauth.NewPacedSelector(coreauth.DefaultPacingConfig())))
	now := time.Now()
	setUsage := func(a *coreauth.Auth, day, used float64) {
		t.Helper()
		cur, _ := manager.GetByID(a.ID)
		up := cur.Clone()
		up.Quota.Signals = map[string]string{
			"Anthropic-Ratelimit-Unified-7d-Reset":       strconv.FormatInt(now.Add(time.Duration((7-day)*24*float64(time.Hour))).Unix(), 10),
			"Anthropic-Ratelimit-Unified-7d-Utilization": strconv.FormatFloat(used, 'f', -1, 64),
		}
		up.Quota.ObservedAt = now
		if _, err := manager.Update(context.Background(), up); err != nil {
			t.Fatal(err)
		}
	}
	oauthA := &coreauth.Auth{ID: "oauth-a.json", Provider: "claude", Status: coreauth.StatusActive, Metadata: map[string]any{"type": "claude", "email": "far-behind@example.com", "access_token": "x", "refresh_token": "y"}}
	oauthB := &coreauth.Auth{ID: "oauth-b.json", Provider: "claude", Status: coreauth.StatusActive, Metadata: map[string]any{"type": "claude", "email": "ahead@example.com", "access_token": "x", "refresh_token": "y"}}
	for _, a := range []*coreauth.Auth{oauthA, oauthB} {
		if _, err := manager.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	setUsage(oauthA, 4, 0.20)    // 80% left over ~71h → ~1.13%/h
	setUsage(oauthB, 1, 1.0)     // at its target: nothing to spend
	setUsage(auths["pa"], 5, .5) // cap .95: 45% left over ~47h → ~0.96%/h

	rec := serveManagement(h, http.MethodGet, "/v8/management/credentials/pacing", "", (*Handler).GetPacing)
	if rec.Code != http.StatusOK {
		t.Fatalf("pacing: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Active    bool `json:"active"`
		Providers map[string]struct {
			Next        string           `json:"next_new_session"`
			Credentials []map[string]any `json:"credentials"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	claude := resp.Providers["claude"]
	if !resp.Active || claude.Next != "far-behind@example.com" {
		t.Fatalf("pacing = %s", rec.Body.String())
	}
	var order []string
	for _, c := range claude.Credentials {
		order = append(order, c["label"].(string)+":"+c["group"].(string))
	}
	want := []string{"far-behind@example.com:to-spend", "pa/a@example.com:to-spend", "ahead@example.com:at-target", "pb/" + auths["pb"].ID + ":disabled"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("order = %v; want %v", order, want)
	}
	if c := claude.Credentials[0]; c["behind_pct"] != 50.0 || c["remaining_pct"] != 80.0 || c["need_rate_pct_per_hour"].(float64) < 1.1 || c["need_rate_pct_per_hour"].(float64) > 1.15 {
		t.Fatalf("first credential = %v", c)
	}

	files := listedFiles(t, h)
	if p, ok := files["pa"]["pacing"].(map[string]any); !ok || p["allowance_pct"] != 76.0 {
		t.Fatalf("auth-files pacing block = %v", files["pa"]["pacing"])
	}
}

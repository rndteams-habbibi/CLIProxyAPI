package management

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestPatchAuthFileFields_ChainedSubscriptionDates(t *testing.T) {
	h, path, auths := chainedTestHandler(t, chainedTestYAML)
	name := auths["pa"].ID
	body := `{"name":"` + name + `","subscription_renews_at":"2026-12-10","subscription_period":"monthly","subscription_ends_at":"2027-01-10"}`
	if rec := serveManagement(h, http.MethodPatch, "/v8/management/credentials/fields", body, (*Handler).PatchAuthFileFields); rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}
	raw, _ := os.ReadFile(path)
	text := string(raw)
	for _, want := range []string{`subscription-renews-at: "2026-12-10"`, "subscription-period: monthly", `subscription-ends-at: "2027-01-10"`, "# keep this comment"} {
		if !strings.Contains(text, want) {
			t.Fatalf("config missing %q:\n%s", want, text)
		}
	}
	if _, err := config.LoadConfig(path); err != nil {
		t.Fatalf("saved config does not load: %v", err)
	}
	sub, _ := listedFiles(t, h)["pa"]["subscription"].(map[string]any)
	if sub == nil || sub["ends_at"] != "2027-01-10" || sub["source"] != "manual" {
		t.Fatalf("subscription not reported: %v", listedFiles(t, h)["pa"])
	}

	// Bad values are rejected; null removes.
	for _, bad := range []string{`"subscription_ends_at":"soon"`, `"subscription_period":"weekly"`} {
		if rec := serveManagement(h, http.MethodPatch, "/v8/management/credentials/fields", `{"name":"`+name+`",`+bad+`}`, (*Handler).PatchAuthFileFields); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400", bad, rec.Code)
		}
	}
	clear := `{"name":"` + name + `","subscription_renews_at":null,"subscription_period":null,"subscription_ends_at":null}`
	if rec := serveManagement(h, http.MethodPatch, "/v8/management/credentials/fields", clear, (*Handler).PatchAuthFileFields); rec.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body.String())
	}
	raw, _ = os.ReadFile(path)
	if strings.Contains(string(raw), "subscription-") {
		t.Fatalf("fields not removed:\n%s", raw)
	}
	if _, ok := listedFiles(t, h)["pa"]["subscription"]; ok {
		t.Fatal("subscription still reported after clearing")
	}
}

func TestPatchAuthFileFields_FileSubscriptionDates(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	manager := coreauth.NewManager(&memoryAuthStore{}, nil, nil)
	record := &coreauth.Auth{
		ID: "sub.json", FileName: "sub.json", Provider: "claude",
		Attributes: map[string]string{"path": "/tmp/sub.json"},
		Metadata:   map[string]any{"type": "claude"},
	}
	if _, err := manager.Register(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	patch := func(body string) int {
		return serveManagement(h, http.MethodPatch, "/v8/management/credentials/fields", body, (*Handler).PatchAuthFileFields).Code
	}
	if code := patch(`{"name":"sub.json","subscription_renews_at":"2026-11-13","subscription_period":"Monthly"}`); code != http.StatusOK {
		t.Fatalf("set: %d", code)
	}
	a, _ := manager.GetByID("sub.json")
	if a.Metadata[coreauth.SubscriptionRenewsAtMetadataKey] != "2026-11-13" || a.Metadata[coreauth.SubscriptionPeriodMetadataKey] != "monthly" {
		t.Fatalf("metadata = %v", a.Metadata)
	}
	rec := serveManagement(h, http.MethodGet, "/v8/management/credentials", "", (*Handler).ListAuthFiles)
	var resp struct {
		Files []map[string]any `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Files) != 1 {
		t.Fatalf("list: %v %s", err, rec.Body.String())
	}
	sub, _ := resp.Files[0]["subscription"].(map[string]any)
	if sub == nil || sub["next_renewal"] == nil || sub["period"] != "monthly" {
		t.Fatalf("subscription block = %v", resp.Files[0]["subscription"])
	}
	for _, bad := range []string{
		`{"name":"sub.json","subscription_renews_at":"2026-13-01"}`,
		`{"name":"sub.json","subscription_renews_at":123}`,
		`{"name":"sub.json","subscription_period":"weekly"}`,
		`{"name":"sub.json","subscription_ends_at.x":"2027-01-01"}`,
	} {
		if code := patch(bad); code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400", bad, code)
		}
	}
	if code := patch(`{"name":"sub.json","subscription_renews_at":null,"subscription_period":""}`); code != http.StatusOK {
		t.Fatalf("clear: %d", code)
	}
	a, _ = manager.GetByID("sub.json")
	if _, ok := a.Metadata[coreauth.SubscriptionRenewsAtMetadataKey]; ok {
		t.Fatalf("renews_at not removed: %v", a.Metadata)
	}
	if _, ok := a.Metadata[coreauth.SubscriptionPeriodMetadataKey]; ok {
		t.Fatalf("period not removed: %v", a.Metadata)
	}
}

package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func patchWeeklyCap(t *testing.T, h *Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPatch, "/v0/management/auth-files/fields", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ctx.Request = req
	h.PatchAuthFileFields(ctx)
	return rec
}

func TestPatchAuthFileFields_WeeklyCapSetChangeRemove(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	manager := coreauth.NewManager(&memoryAuthStore{}, nil, nil)
	record := &coreauth.Auth{
		ID: "cap.json", FileName: "cap.json", Provider: "claude",
		Attributes: map[string]string{"path": "/tmp/cap.json"},
		Metadata:   map[string]any{"type": "claude"},
	}
	if _, err := manager.Register(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	get := func() (any, bool) {
		a, _ := manager.GetByID("cap.json")
		v, ok := a.Metadata[coreauth.WeeklyCapMetadataKey]
		return v, ok
	}

	for _, tc := range []struct {
		body string
		want float64
	}{
		{`{"name":"cap.json","weekly_cap":95}`, 0.95},
		{`{"name":"cap.json","weekly_cap":0.98}`, 0.98},
		{`{"name":"cap.json","weekly_cap":"99%"}`, 0.99},
	} {
		if rec := patchWeeklyCap(t, h, tc.body); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d %s", tc.body, rec.Code, rec.Body.String())
		}
		if v, ok := get(); !ok || v != tc.want {
			t.Fatalf("%s: weekly_cap = %#v, want %v", tc.body, v, tc.want)
		}
	}
	// 100%, 0 and null all remove the cap.
	for _, body := range []string{`{"name":"cap.json","weekly_cap":100}`, `{"name":"cap.json","weekly_cap":0}`, `{"name":"cap.json","weekly_cap":null}`} {
		_ = patchWeeklyCap(t, h, `{"name":"cap.json","weekly_cap":90}`)
		if rec := patchWeeklyCap(t, h, body); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d %s", body, rec.Code, rec.Body.String())
		}
		if v, ok := get(); ok {
			t.Fatalf("%s: weekly_cap still set to %#v", body, v)
		}
	}
	for _, body := range []string{`{"name":"cap.json","weekly_cap":-1}`, `{"name":"cap.json","weekly_cap":"lots"}`, `{"name":"cap.json","weekly_cap":true}`, `{"name":"cap.json","weekly_cap.x":1}`} {
		if rec := patchWeeklyCap(t, h, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400", body, rec.Code)
		}
	}
}

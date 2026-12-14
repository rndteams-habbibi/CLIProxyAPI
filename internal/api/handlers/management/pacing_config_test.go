package management

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestPatchPacingConfig_PersistsAndValidates(t *testing.T) {
	h, path, _ := chainedTestHandler(t, chainedTestYAML)
	patch := func(body string) (int, string) {
		rec := serveManagement(h, http.MethodPatch, "/v8/management/credentials/pacing/config", body, (*Handler).PatchPacingConfig)
		return rec.Code, rec.Body.String()
	}
	if code, out := patch(`{"strategy":"paced","curve":[[2,50],[7,100]],"land_before":"30m","rescue_window":12,"avoid_5h_above":85,"poll_oauth_usage":"10m"}`); code != http.StatusOK {
		t.Fatalf("patch: %d %s", code, out)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "# keep this comment") {
		t.Fatalf("comments lost:\n%s", raw)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Routing.Pacing
	if cfg.Routing.Strategy != "paced" || len(p.Curve) != 3 || p.Curve[1][0] != 2 || p.Curve[1][1] != 0.5 ||
		p.LandBefore != "30m" || p.RescueWindow != "12h" || p.Avoid5hAbove == nil || *p.Avoid5hAbove != 0.85 || p.PollOAuthUsage != "10m" {
		t.Fatalf("reloaded routing = %+v (pacing %+v)\n%s", cfg.Routing, p, raw)
	}
	// The pacing view previews the stored curve.
	rec := serveManagement(h, http.MethodGet, "/v8/management/credentials/pacing", "", (*Handler).GetPacing)
	if !strings.Contains(rec.Body.String(), `"curve_text":"0d:0% 2d:50% 7d:100%"`) || !strings.Contains(rec.Body.String(), `"config":{`) {
		t.Fatalf("pacing view = %s", rec.Body.String())
	}

	for _, bad := range []string{
		`{"strategy":"nope"}`,
		`{"curve":[[3,0.6],[5,0.2]]}`,
		`{"land_before":"2d"}`,
		`{"land_before":"25h"}`,
		`{"rescue_window":"-1h"}`,
		`{"rescue_window":true}`,
		`{"avoid_5h_above":150}`,
		`{"poll_oauth_usage":"10s"}`,
		`{"weird":1}`,
		`{}`,
	} {
		if code, out := patch(bad); code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", bad, code, out)
		}
	}
	// null removes fields; the strategy change alone keeps the curve.
	if code, out := patch(`{"curve":null,"landing":null,"land_before":null,"rescue_window":"0","avoid_5h_above":null,"poll_oauth_usage":"off","strategy":"soonest-reset"}`); code != http.StatusOK {
		t.Fatalf("reset: %d %s", code, out)
	}
	cfg, _ = config.LoadConfig(path)
	p = cfg.Routing.Pacing
	if cfg.Routing.Strategy != "soonest-reset" || len(p.Curve) != 0 || p.Landing != 0 || p.LandBefore != "" || p.RescueWindow != "0" || p.Avoid5hAbove != nil || p.PollOAuthUsage != "0" {
		t.Fatalf("after reset = %+v", cfg.Routing)
	}
}

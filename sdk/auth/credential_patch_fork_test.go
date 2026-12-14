package auth

import (
	"testing"

	"github.com/MoeForge/moego/json"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestForkCredentialPatchWeeklyCapAndPacingCurve(t *testing.T) {
	a := &coreauth.Auth{Metadata: map[string]any{"type": "claude"}}
	apply := func(body string) error {
		var req map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatal(err)
		}
		p, err := ParseCredentialFieldPatch(req)
		if err != nil {
			return err
		}
		p.Apply(a)
		return nil
	}
	if err := apply(`{"weekly_cap":"95%","pacing_curve":[[0,0],[3,0.6],[7,1]]}`); err != nil {
		t.Fatal(err)
	}
	if a.Metadata[coreauth.WeeklyCapMetadataKey] != 0.95 {
		t.Fatalf("weekly_cap = %#v", a.Metadata[coreauth.WeeklyCapMetadataKey])
	}
	if _, ok := a.Metadata[coreauth.PacingCurveMetadataKey]; !ok {
		t.Fatal("pacing_curve not stored")
	}
	if err := apply(`{"weekly_cap":null,"pacing_curve":null}`); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Metadata[coreauth.WeeklyCapMetadataKey]; ok {
		t.Fatal("weekly_cap not removed")
	}
	if _, ok := a.Metadata[coreauth.PacingCurveMetadataKey]; ok {
		t.Fatal("pacing_curve not removed")
	}
	for _, bad := range []string{`{"weekly_cap":-1}`, `{"weekly_cap":true}`, `{"weekly_cap.x":1}`, `{"pacing_curve":[[0,0.5],[7,0.2]]}`, `{"pacing_curve.x":1}`} {
		if err := apply(bad); err == nil {
			t.Fatalf("%s: expected error", bad)
		}
	}
}

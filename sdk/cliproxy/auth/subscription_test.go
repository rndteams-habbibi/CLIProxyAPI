package auth

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func mustDay(t *testing.T, s string) time.Time {
	t.Helper()
	d, err := time.ParseInLocation("2006-01-02", s, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestNextSubscriptionRenewal(t *testing.T) {
	for _, tc := range []struct {
		anchor, now, period, want string
	}{
		{"2026-11-13", "2026-12-14", "monthly", "2027-01-13"},
		{"2026-11-13", "2026-12-13", "monthly", "2026-12-13"}, // renewal day itself (midnight) counts
		{"2027-03-01", "2026-12-14", "monthly", "2027-03-01"}, // future anchor stays
		{"2025-06-17", "2026-12-14", "monthly", "2026-12-17"},
		{"2026-01-31", "2026-02-10", "monthly", "2026-02-28"}, // clamp to short month
		{"2026-01-31", "2026-03-01", "monthly", "2026-03-31"}, // back to the 31st, no drift
		{"2028-01-31", "2028-02-10", "monthly", "2028-02-29"}, // leap year
		{"2024-02-29", "2026-12-14", "yearly", "2027-02-28"},
		{"2025-12-20", "2026-12-14", "yearly", "2026-12-20"},
		{"2026-12-01", "2026-12-14", "none", "2026-12-01"},
		{"2026-12-31", "2027-01-05", "monthly", "2027-01-31"}, // across year end
	} {
		got := NextSubscriptionRenewal(mustDay(t, tc.anchor), tc.period, mustDay(t, tc.now))
		if got.Format("2006-01-02") != tc.want {
			t.Errorf("%s %s from %s = %s, want %s", tc.period, tc.anchor, tc.now, got.Format("2006-01-02"), tc.want)
		}
	}
}

func TestNormalizeSubscriptionFields(t *testing.T) {
	for _, ok := range []string{"2026-12-31", " 2027-01-10 ", "2027-01-13T00:26:55Z"} {
		if _, remove, err := NormalizeSubscriptionDate(ok); err != nil || remove {
			t.Errorf("%q: err %v remove %v", ok, err, remove)
		}
	}
	for _, bad := range []any{"2026-13-01", "tomorrow", 20261231, true} {
		if _, _, err := NormalizeSubscriptionDate(bad); err == nil {
			t.Errorf("%v: expected error", bad)
		}
	}
	for _, rm := range []any{nil, "", "  "} {
		if _, remove, err := NormalizeSubscriptionDate(rm); err != nil || !remove {
			t.Errorf("%v: should remove", rm)
		}
	}
	if p, _, err := NormalizeSubscriptionPeriod("Annual"); err != nil || p != SubscriptionPeriodYearly {
		t.Errorf("Annual -> %q %v", p, err)
	}
	if _, _, err := NormalizeSubscriptionPeriod("weekly"); err == nil {
		t.Error("weekly should be rejected")
	}
}

func codexAuthWithUntil(t *testing.T, until string) *Auth {
	t.Helper()
	claims, _ := json.Marshal(map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_subscription_active_until": until}})
	token := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
	return &Auth{Provider: "codex", Metadata: map[string]any{"id_token": token}}
}

func TestSubscriptionStatus(t *testing.T) {
	now := time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)
	claude := func(meta map[string]any) *Auth { return &Auth{Provider: "claude", Metadata: meta} }
	for _, tc := range []struct {
		name   string
		auth   *Auth
		status string
		source string
		next   string
		ends   string
	}{
		{"nothing", claude(map[string]any{}), "unknown", "", "", ""},
		{"monthly rolls", claude(map[string]any{"subscription_renews_at": "2026-11-13"}), "ok", "manual", "2027-01-13", ""},
		{"renewing soon", claude(map[string]any{"subscription_renews_at": "2026-11-16"}), "renewing_soon", "manual", "2026-12-16", ""},
		{"yearly", claude(map[string]any{"subscription_renews_at": "2026-03-01", "subscription_period": "yearly"}), "ok", "manual", "2027-03-01", ""},
		{"ending: no renewal after end", claude(map[string]any{"subscription_renews_at": "2026-12-10", "subscription_ends_at": "2027-01-10"}), "ending", "manual", "", "2027-01-10"},
		{"ending soon", claude(map[string]any{"subscription_ends_at": "2026-12-20"}), "ending_soon", "manual", "", "2026-12-20"},
		{"ended", claude(map[string]any{"subscription_ends_at": "2026-12-01"}), "ended", "manual", "", "2026-12-01"},
		{"renewal before end still shown", claude(map[string]any{"subscription_renews_at": "2026-11-20", "subscription_ends_at": "2027-06-01"}), "ending", "manual", "2026-12-20", "2027-06-01"},
		{"renews today", claude(map[string]any{"subscription_renews_at": "2026-11-14"}), "renewing_soon", "manual", "2026-12-14", ""},
		{"ends today not ended", claude(map[string]any{"subscription_ends_at": "2026-12-14"}), "ending_soon", "manual", "", "2026-12-14"},
		{"ended yesterday", claude(map[string]any{"subscription_ends_at": "2026-12-13"}), "ended", "manual", "", "2026-12-13"},
		{"codex token passed", codexAuthWithUntil(t, "2026-12-14T20:00:00Z"), "lapsed", "codex_token", "", ""},
		{"one-off past date lapsed", claude(map[string]any{"subscription_renews_at": "2026-12-01", "subscription_period": "none"}), "lapsed", "manual", "", ""},
		{"codex token", codexAuthWithUntil(t, "2027-01-13T00:26:55+00:00"), "ok", "codex_token", "2027-01-13", ""},
		{"codex manual wins", func() *Auth {
			a := codexAuthWithUntil(t, "2027-01-13T00:26:55+00:00")
			a.Metadata["subscription_ends_at"] = "2026-12-31"
			return a
		}(), "ending", "manual", "", "2026-12-31"},
	} {
		info := SubscriptionStatus(tc.auth, now, time.UTC)
		next, ends := "", ""
		if !info.NextRenewal.IsZero() {
			next = info.NextRenewal.UTC().Format("2006-01-02")
		}
		if !info.EndsAtTime.IsZero() {
			ends = info.EndsAtTime.Format("2006-01-02")
		}
		if info.Status != tc.status || info.Source != tc.source || next != tc.next || ends != tc.ends {
			t.Errorf("%s: got status=%s source=%s next=%s ends=%s; want %s %s %s %s",
				tc.name, info.Status, info.Source, next, ends, tc.status, tc.source, tc.next, tc.ends)
		}
	}
}

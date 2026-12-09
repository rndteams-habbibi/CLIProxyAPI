package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestV8ChainedQuotaSourceFields(t *testing.T) {
	raw := `config-version: 8
api-keys:
  claude:
    - name: android-s10
      base-url: http://phone.ts.net:8317
      prefix: phone
      weekly-cap: 0.95
      quota-source:
        management-key: secret
        email: me@example.com
      keys:
        - api-key: sk-phone
  codex:
    - name: android-codex
      base-url: http://phone.ts.net:8317/v1
      keys:
        - api-key: sk-phone
          quota-source:
            management-key: secret2
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ClaudeKey) != 1 || len(cfg.CodexKey) != 1 {
		t.Fatalf("keys: claude=%d codex=%d", len(cfg.ClaudeKey), len(cfg.CodexKey))
	}
	ck := cfg.ClaudeKey[0]
	if ck.WeeklyCap != 0.95 || ck.QuotaSource == nil || ck.QuotaSource.ManagementKey != "secret" || ck.QuotaSource.Email != "me@example.com" {
		t.Fatalf("claude key = %+v / %+v", ck, ck.QuotaSource)
	}
	if cfg.CodexKey[0].QuotaSource == nil || cfg.CodexKey[0].QuotaSource.ManagementKey != "secret2" {
		t.Fatalf("codex quota source = %+v", cfg.CodexKey[0].QuotaSource)
	}
}

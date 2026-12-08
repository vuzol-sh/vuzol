package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vuzol-sh/vuzol/internal/config"
)

func TestLoadValidConfig(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "pg_url")
	if err := os.WriteFile(secretFile, []byte("pg-secret-value-from-file\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	t.Setenv("TEST_GH_TOKEN", "ghp_testtoken1234567890")

	cfgYAML := `
audit:
  path: ` + filepath.Join(dir, "audit.jsonl") + `
  log_arguments: false

policy:
  default_action: deny
  allow:
    - name: allow-github-read
      tool: github__get_*
  deny:
    - name: block-sql-drop
      tool: postgres__query
      args_regex: "(?i)\\bDROP\\b"

redaction:
  custom_patterns:
    - name: internal-token
      regex: "vzl_[a-zA-Z0-9]{16}"

servers:
  github:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-github"]
    secrets:
      GITHUB_TOKEN: env:TEST_GH_TOKEN
  postgres:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-postgres"]
    secrets:
      DATABASE_URL: file:` + secretFile + `
`
	cfgPath := writeTempConfig(t, dir, cfgYAML)

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.Audit.LogArgumentsEnabled() {
		t.Fatalf("expected LogArgumentsEnabled() to be false")
	}
	if cfg.Policy.DefaultAction != config.ActionDeny {
		t.Fatalf("expected default_action %q, got %q", config.ActionDeny, cfg.Policy.DefaultAction)
	}

	gh := cfg.Servers["github"]
	if got := gh.ResolvedSecrets["GITHUB_TOKEN"]; got != "ghp_testtoken1234567890" {
		t.Fatalf("unexpected github secret: %q", got)
	}

	pg := cfg.Servers["postgres"]
	if got := pg.ResolvedSecrets["DATABASE_URL"]; got != "pg-secret-value-from-file" {
		t.Fatalf("unexpected postgres secret: %q", got)
	}

	secrets := cfg.SecretValues()
	wantSecrets := []string{"ghp_testtoken1234567890", "pg-secret-value-from-file"}
	if !slices.Equal(secrets, wantSecrets) {
		t.Fatalf("SecretValues() = %v, want %v", secrets, wantSecrets)
	}
}

func TestLoadDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg-config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "xdg-state"))

	cfgPath := writeTempConfig(t, dir, `
servers:
  echo:
    command: /bin/echo
`)

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.Policy.DefaultAction != config.ActionAllow {
		t.Fatalf("expected default_action %q, got %q", config.ActionAllow, cfg.Policy.DefaultAction)
	}
	if !cfg.Audit.LogArgumentsEnabled() {
		t.Fatalf("expected LogArgumentsEnabled() to default to true")
	}
	wantAuditPath := filepath.Join(dir, "xdg-state", "vuzol", "audit.jsonl")
	if cfg.Audit.Path != wantAuditPath {
		t.Fatalf("Audit.Path = %q, want %q", cfg.Audit.Path, wantAuditPath)
	}

	defaultCfgPath, err := config.DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath() unexpected error: %v", err)
	}
	wantCfgPath := filepath.Join(dir, "xdg-config", "vuzol", "config.yaml")
	if defaultCfgPath != wantCfgPath {
		t.Fatalf("DefaultPath() = %q, want %q", defaultCfgPath, wantCfgPath)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "invalid yaml syntax",
			yaml:    "servers:\n  github: [unclosed\n",
			wantErr: "parse config",
		},
		{
			name:    "unknown field",
			yaml:    "polcy:\n  default_action: allow\n",
			wantErr: "field polcy not found",
		},
		{
			name:    "invalid default action",
			yaml:    "policy:\n  default_action: maybe\n",
			wantErr: "policy.default_action",
		},
		{
			name:    "invalid tool glob",
			yaml:    "policy:\n  deny:\n    - name: bad\n      tool: \"github__[bad\"\n",
			wantErr: "invalid tool glob",
		},
		{
			name:    "invalid args regex",
			yaml:    "policy:\n  deny:\n    - name: bad\n      tool: \"github__*\"\n      args_regex: \"[unclosed\"\n",
			wantErr: "invalid args_regex",
		},
		{
			name:    "invalid redaction regex",
			yaml:    "redaction:\n  custom_patterns:\n    - name: bad\n      regex: \"[unclosed\"\n",
			wantErr: "invalid regex",
		},
		{
			name:    "server name contains double underscore",
			yaml:    "servers:\n  my__server:\n    command: echo\n",
			wantErr: "not contain \"__\"",
		},
		{
			name:    "server missing command",
			yaml:    "servers:\n  github:\n    args: [\"-y\"]\n",
			wantErr: "command is required",
		},
		{
			name:    "plaintext secret rejected",
			yaml:    "servers:\n  github:\n    command: echo\n    secrets:\n      TOKEN: ghp_rawsecret\n",
			wantErr: "plaintext secrets are not allowed",
		},
		{
			name:    "missing env secret",
			yaml:    "servers:\n  github:\n    command: echo\n    secrets:\n      TOKEN: env:VUZOL_DEFINITELY_UNSET_VAR\n",
			wantErr: "is not set or empty",
		},
		{
			name:    "missing file secret",
			yaml:    "servers:\n  github:\n    command: echo\n    secrets:\n      TOKEN: file:/nonexistent/vuzol/secret\n",
			wantErr: "stat secret file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := writeTempConfig(t, dir, tc.yaml)

			_, err := config.Load(cfgPath)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestFileSecretSecurityChecks(t *testing.T) {
	t.Run("insecure permissions rejected", func(t *testing.T) {
		dir := t.TempDir()
		secretFile := filepath.Join(dir, "secret")
		//nolint:gosec // Intentionally creates a world-readable file to verify rejection.
		if err := os.WriteFile(secretFile, []byte("topsecret"), 0o644); err != nil {
			t.Fatalf("write secret file: %v", err)
		}

		cfgPath := writeTempConfig(t, dir, "servers:\n  s:\n    command: echo\n    secrets:\n      KEY: file:"+secretFile+"\n")
		_, err := config.Load(cfgPath)
		if err == nil || !strings.Contains(err.Error(), "insecure permissions") {
			t.Fatalf("expected insecure permissions error, got: %v", err)
		}
	})

	t.Run("empty secret file rejected", func(t *testing.T) {
		dir := t.TempDir()
		secretFile := filepath.Join(dir, "empty")
		if err := os.WriteFile(secretFile, []byte("   \n"), 0o600); err != nil {
			t.Fatalf("write secret file: %v", err)
		}

		cfgPath := writeTempConfig(t, dir, "servers:\n  s:\n    command: echo\n    secrets:\n      KEY: file:"+secretFile+"\n")
		_, err := config.Load(cfgPath)
		if err == nil || !strings.Contains(err.Error(), "is empty") {
			t.Fatalf("expected empty file error, got: %v", err)
		}
	})
}

func writeTempConfig(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}
	return p
}

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeConfig writes a config.yaml into a fresh temp dir and returns its path.
// The audit log is pointed into the same dir so tests never touch ~/.local.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body = "audit:\n  path: " + filepath.Join(dir, "audit.jsonl") + "\n" + body
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const validConfig = `
policy:
  default_action: allow
  deny:
    - name: no-drop
      tool: "psql__*"
      args_regex: '(?i)\bdrop\s+table\b'
    - name: no-delete-repo
      tool: "github__delete_repository"
  allow:
    - name: read-only-fs
      tool: "fs__read_*"
redaction:
  custom_patterns:
    - name: internal-id
      regex: 'INT-[0-9]{6}'
servers:
  psql:
    command: psql-mcp
`

func TestRun(t *testing.T) {
	valid := writeConfig(t, validConfig)
	badRegex := writeConfig(t, `
policy:
  deny:
    - name: broken
      tool: "x__*"
      args_regex: "(unclosed"
`)
	t.Setenv("VUZOL_TEST_EMPTY_TOKEN", "")
	missingSecret := writeConfig(t, `
servers:
  github:
    command: github-mcp
    secrets:
      GITHUB_TOKEN: env:VUZOL_TEST_EMPTY_TOKEN
`)
	// config accepts this regex, but the redactor rejects patterns that
	// match the empty string: this exercises buildPolicy, not config.Load.
	emptyMatch := writeConfig(t, `
redaction:
  custom_patterns:
    - name: greedy
      regex: "a*"
`)
	missingFile := filepath.Join(t.TempDir(), "nope.yaml")

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // substring; "" means stdout must be empty
		wantStderr string // substring; "" means stderr must be empty
	}{
		{
			name:       "no command prints usage",
			args:       nil,
			wantCode:   exitUsage,
			wantStderr: "Usage: vuzol <command>",
		},
		{
			name:       "unknown command",
			args:       []string{"serv"},
			wantCode:   exitUsage,
			wantStderr: `unknown command "serv"`,
		},
		{
			name:       "help goes to stdout",
			args:       []string{"--help"},
			wantCode:   exitOK,
			wantStdout: "Usage: vuzol <command>",
		},
		{
			name:       "version",
			args:       []string{"version"},
			wantCode:   exitOK,
			wantStdout: "vuzol dev\n",
		},
		{
			name:       "version rejects arguments",
			args:       []string{"version", "extra"},
			wantCode:   exitUsage,
			wantStderr: "version takes no arguments",
		},
		{
			name:       "validate ok prints summary",
			args:       []string{"validate", "--config", valid},
			wantCode:   exitOK,
			wantStdout: "config OK: 1 server(s), 1 allow rule(s), 2 deny rule(s), 1 custom redaction pattern(s)\n",
		},
		{
			name:       "validate single-dash flag",
			args:       []string{"validate", "-config", valid},
			wantCode:   exitOK,
			wantStdout: "config OK",
		},
		{
			name:       "validate bad regex",
			args:       []string{"validate", "--config", badRegex},
			wantCode:   exitError,
			wantStderr: "invalid args_regex",
		},
		{
			name:       "validate redactor rejects empty-matching pattern",
			args:       []string{"validate", "--config", emptyMatch},
			wantCode:   exitError,
			wantStderr: "vuzol: build redactor:",
		},
		{
			name:       "validate missing secret",
			args:       []string{"validate", "--config", missingSecret},
			wantCode:   exitError,
			wantStderr: `environment variable "VUZOL_TEST_EMPTY_TOKEN" is not set or empty`,
		},
		{
			name:       "validate missing file",
			args:       []string{"validate", "--config", missingFile},
			wantCode:   exitError,
			wantStderr: "load config: open config",
		},
		{
			name:       "validate unknown flag",
			args:       []string{"validate", "--bogus"},
			wantCode:   exitUsage,
			wantStderr: "flag provided but not defined: -bogus",
		},
		{
			name:       "validate extra arguments",
			args:       []string{"validate", "--config", valid, "extra"},
			wantCode:   exitUsage,
			wantStderr: `unexpected arguments ["extra"]`,
		},
		{
			name:       "validate -h shows flags and exits 0",
			args:       []string{"validate", "-h"},
			wantCode:   exitOK,
			wantStderr: "-config string",
		},
		{
			name:       "serve bad config fails on stderr only",
			args:       []string{"serve", "--config", badRegex},
			wantCode:   exitError,
			wantStderr: "vuzol: load config:",
		},
		{
			name:       "serve missing upstream binary fails on stderr only",
			args:       []string{"serve", "--config", valid},
			wantCode:   exitError,
			wantStderr: `start upstreams: upstream "psql"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), tt.args, &stdout, &stderr)

			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %q)", code, tt.wantCode, stderr.String())
			}
			checkOutput(t, "stdout", stdout.String(), tt.wantStdout)
			checkOutput(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}

func checkOutput(t *testing.T, name, got, want string) {
	t.Helper()
	if want == "" {
		if got != "" {
			t.Errorf("%s must be empty, got %q", name, got)
		}
		return
	}
	if !strings.Contains(got, want) {
		t.Errorf("%s = %q, want it to contain %q", name, got, want)
	}
}

func TestValidateDoesNotCreateAuditLog(t *testing.T) {
	path := writeConfig(t, validConfig)
	if _, err := validate(path); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(filepath.Dir(path), "audit.jsonl")
	if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
		t.Fatalf("validate must not create %s, stat err = %v", auditPath, err)
	}
}

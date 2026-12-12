package policy_test

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/vuzol-sh/vuzol/internal/policy"
)

func TestEvaluate(t *testing.T) {
	sqlGuard := policy.EvaluatorConfig{
		DefaultAction: policy.ActionAllow,
		Deny: []policy.Rule{
			{Name: "block-destructive-sql", Tool: "postgres__query", ArgsRegex: `(?i)\b(DROP|TRUNCATE)\b`},
		},
	}

	tests := []struct {
		name        string
		cfg         policy.EvaluatorConfig
		tool        string
		args        map[string]any
		wantAllowed bool
		wantRule    string
	}{
		{
			name:        "default allow when no rule matches",
			cfg:         policy.EvaluatorConfig{DefaultAction: policy.ActionAllow},
			tool:        "github__create_issue",
			wantAllowed: true,
		},
		{
			name:        "default deny when no rule matches",
			cfg:         policy.EvaluatorConfig{DefaultAction: policy.ActionDeny},
			tool:        "github__create_issue",
			wantAllowed: false,
		},
		{
			name: "deny glob suffix",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny:          []policy.Rule{{Name: "no-delete", Tool: "github__delete_*"}},
			},
			tool:        "github__delete_repo",
			wantAllowed: false,
			wantRule:    "no-delete",
		},
		{
			name: "deny glob does not match other tools",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny:          []policy.Rule{{Name: "no-delete", Tool: "github__delete_*"}},
			},
			tool:        "github__get_repo",
			wantAllowed: true,
		},
		{
			name: "deny glob any server",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny:          []policy.Rule{{Name: "no-delete-anywhere", Tool: "*__delete_*"}},
			},
			tool:        "linear__delete_task",
			wantAllowed: false,
			wantRule:    "no-delete-anywhere",
		},
		{
			name: "allowlist with default deny",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionDeny,
				Allow:         []policy.Rule{{Name: "read-only", Tool: "github__get_*"}},
			},
			tool:        "github__get_repo",
			wantAllowed: true,
			wantRule:    "read-only",
		},
		{
			name: "deny overrides allow",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionDeny,
				Allow:         []policy.Rule{{Name: "all-github", Tool: "github__*"}},
				Deny:          []policy.Rule{{Name: "no-delete", Tool: "github__delete_*"}},
			},
			tool:        "github__delete_repo",
			wantAllowed: false,
			wantRule:    "no-delete",
		},
		{
			name: "first matching deny rule is reported",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny: []policy.Rule{
					{Name: "first", Tool: "github__*"},
					{Name: "second", Tool: "github__delete_*"},
				},
			},
			tool:        "github__delete_repo",
			wantAllowed: false,
			wantRule:    "first",
		},
		{
			name:        "args regex matches",
			cfg:         sqlGuard,
			tool:        "postgres__query",
			args:        map[string]any{"sql": "drop table users"},
			wantAllowed: false,
			wantRule:    "block-destructive-sql",
		},
		{
			name:        "args regex does not match safe query",
			cfg:         sqlGuard,
			tool:        "postgres__query",
			args:        map[string]any{"sql": "SELECT * FROM users"},
			wantAllowed: true,
		},
		{
			name:        "args regex sees raw newlines",
			cfg:         sqlGuard,
			tool:        "postgres__query",
			args:        map[string]any{"sql": "SELECT 1;\nDROP\tTABLE users"},
			wantAllowed: false,
			wantRule:    "block-destructive-sql",
		},
		{
			name: "args regex finds nested values",
			cfg:  sqlGuard,
			tool: "postgres__query",
			args: map[string]any{
				"batch": []any{
					map[string]any{"sql": "SELECT 1"},
					map[string]any{"sql": "TRUNCATE logs"},
				},
			},
			wantAllowed: false,
			wantRule:    "block-destructive-sql",
		},
		{
			name: "args regex matches json numbers",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny:          []policy.Rule{{Name: "protect-admin", Tool: "users__delete", ArgsRegex: `^1$`}},
			},
			tool:        "users__delete",
			args:        map[string]any{"id": json.Number("1")},
			wantAllowed: false,
			wantRule:    "protect-admin",
		},
		{
			name: "args regex ignores map keys",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny:          []policy.Rule{{Name: "no-drop", Tool: "*", ArgsRegex: `(?i)drop`}},
			},
			tool:        "files__read",
			args:        map[string]any{"drop": "readme.md"},
			wantAllowed: true,
		},
		{
			name:        "rule with args regex does not match empty args",
			cfg:         sqlGuard,
			tool:        "postgres__query",
			args:        map[string]any{},
			wantAllowed: true,
		},
		{
			name:        "rule with args regex does not match nil args",
			cfg:         sqlGuard,
			tool:        "postgres__query",
			wantAllowed: true,
		},
		{
			name:        "args regex rule does not apply to other tools",
			cfg:         sqlGuard,
			tool:        "postgres__list_tables",
			args:        map[string]any{"filter": "DROP"},
			wantAllowed: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := policy.NewEvaluator(tc.cfg)
			if err != nil {
				t.Fatalf("NewEvaluator() unexpected error: %v", err)
			}

			got := ev.Evaluate(tc.tool, tc.args)
			if got.Allowed != tc.wantAllowed {
				t.Fatalf("Allowed = %v, want %v (decision: %+v)", got.Allowed, tc.wantAllowed, got)
			}
			if got.Rule != tc.wantRule {
				t.Fatalf("Rule = %q, want %q", got.Rule, tc.wantRule)
			}
			if got.Reason == "" {
				t.Fatalf("Reason is empty")
			}
		})
	}
}

func TestNewEvaluatorErrors(t *testing.T) {
	tests := []struct {
		name    string
		cfg     policy.EvaluatorConfig
		wantErr string
	}{
		{
			name:    "empty default action",
			cfg:     policy.EvaluatorConfig{},
			wantErr: "invalid default action",
		},
		{
			name:    "unknown default action",
			cfg:     policy.EvaluatorConfig{DefaultAction: "maybe"},
			wantErr: "invalid default action",
		},
		{
			name: "empty tool glob",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny:          []policy.Rule{{Name: "bad"}},
			},
			wantErr: "tool is required",
		},
		{
			name: "invalid tool glob",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Allow:         []policy.Rule{{Name: "bad", Tool: "github__[bad"}},
			},
			wantErr: "invalid tool glob",
		},
		{
			name: "invalid args regex",
			cfg: policy.EvaluatorConfig{
				DefaultAction: policy.ActionAllow,
				Deny:          []policy.Rule{{Name: "bad", Tool: "github__*", ArgsRegex: "[unclosed"}},
			},
			wantErr: "invalid args regex",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.NewEvaluator(tc.cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestEvaluateConcurrent(t *testing.T) {
	ev, err := policy.NewEvaluator(policy.EvaluatorConfig{
		DefaultAction: policy.ActionAllow,
		Deny:          []policy.Rule{{Name: "no-drop", Tool: "postgres__query", ArgsRegex: `(?i)\bDROP\b`}},
	})
	if err != nil {
		t.Fatalf("NewEvaluator() unexpected error: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			sql := "SELECT 1"
			if i%2 == 0 {
				sql = "DROP TABLE users"
			}
			got := ev.Evaluate("postgres__query", map[string]any{"sql": sql})
			if got.Allowed == (i%2 == 0) {
				t.Errorf("call %d: Allowed = %v for %q", i, got.Allowed, sql)
			}
		})
	}
	wg.Wait()
}

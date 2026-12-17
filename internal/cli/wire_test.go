package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/vuzol-sh/vuzol/internal/audit"
	"github.com/vuzol-sh/vuzol/internal/config"
	"github.com/vuzol-sh/vuzol/internal/policy"
	"github.com/vuzol-sh/vuzol/internal/proxy"
)

func TestEvaluatorConfig(t *testing.T) {
	in := config.PolicyConfig{
		DefaultAction: "deny",
		Allow:         []config.RuleConfig{{Name: "fs", Tool: "fs__read_*"}},
		Deny:          []config.RuleConfig{{Name: "no-drop", Tool: "psql__*", ArgsRegex: "DROP"}},
	}
	want := policy.EvaluatorConfig{
		DefaultAction: "deny",
		Allow:         []policy.Rule{{Name: "fs", Tool: "fs__read_*"}},
		Deny:          []policy.Rule{{Name: "no-drop", Tool: "psql__*", ArgsRegex: "DROP"}},
	}
	if got := evaluatorConfig(&in); !reflect.DeepEqual(got, want) {
		t.Errorf("evaluatorConfig = %+v, want %+v", got, want)
	}
}

func TestCustomPatterns(t *testing.T) {
	in := config.RedactionConfig{CustomPatterns: []config.PatternConfig{{Name: "id", Regex: "INT-[0-9]+"}}}
	want := []policy.Pattern{{Name: "id", Regex: "INT-[0-9]+"}}
	if got := customPatterns(&in); !reflect.DeepEqual(got, want) {
		t.Errorf("customPatterns = %+v, want %+v", got, want)
	}
}

func TestServerSpecs(t *testing.T) {
	var stderr bytes.Buffer
	servers := map[string]config.ServerConfig{
		"github": {
			Command:         "github-mcp",
			Args:            []string{"stdio"},
			Secrets:         map[string]string{"GITHUB_TOKEN": "env:GH"},
			ResolvedSecrets: map[string]string{"GITHUB_TOKEN": "ghp_real"},
		},
	}

	specs := serverSpecs(servers, &stderr)
	if len(specs) != 1 {
		t.Fatalf("got %d specs, want 1", len(specs))
	}
	s := specs[0]
	if s.Name != "github" || s.Command != "github-mcp" || !reflect.DeepEqual(s.Args, []string{"stdio"}) {
		t.Errorf("spec = %+v", s)
	}
	// The process must get the resolved value, never the env:/file: reference.
	if s.Secrets["GITHUB_TOKEN"] != "ghp_real" {
		t.Errorf("secret = %q, want the resolved value", s.Secrets["GITHUB_TOKEN"])
	}
	if s.Stderr != &stderr {
		t.Error("upstream stderr must be the writer passed to serverSpecs")
	}
}

func TestEvaluatorAdapter(t *testing.T) {
	ev, err := policy.NewEvaluator(policy.EvaluatorConfig{
		DefaultAction: policy.ActionAllow,
		Deny:          []policy.Rule{{Name: "no-drop", Tool: "psql__*", ArgsRegex: "DROP"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	got := evaluatorAdapter{evaluator: ev}.Evaluate("psql__query", map[string]any{"sql": "DROP TABLE x"})
	want := proxy.Decision{Allowed: false, Rule: "no-drop", Reason: "matched deny rule"}
	if got != want {
		t.Errorf("Evaluate = %+v, want %+v", got, want)
	}
}

func TestAuditAdapter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	noRedact := func(s string) (string, int) { return s, 0 }
	logger, err := audit.NewLogger(path, false, noRedact)
	if err != nil {
		t.Fatal(err)
	}

	err = auditAdapter{logger: logger}.Log(proxy.AuditEvent{
		Timestamp: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		Server:    "psql",
		Tool:      "psql__query",
		Decision:  proxy.DecisionDeny,
		Rule:      "no-drop",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("audit line is not JSON: %v (%q)", err, data)
	}
	if rec["tool"] != "psql__query" || rec["decision"] != "deny" || rec["rule"] != "no-drop" {
		t.Errorf("record = %v", rec)
	}
}

func TestImplementationUsesVersion(t *testing.T) {
	old := Version
	Version = "v9.9.9"
	t.Cleanup(func() { Version = old })

	impl := implementation()
	if impl.Name != "vuzol" || impl.Version != "v9.9.9" {
		t.Errorf("implementation = %+v", impl)
	}
}

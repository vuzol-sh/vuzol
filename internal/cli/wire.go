package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/vuzol-sh/vuzol/internal/audit"
	"github.com/vuzol-sh/vuzol/internal/config"
	"github.com/vuzol-sh/vuzol/internal/policy"
	"github.com/vuzol-sh/vuzol/internal/proxy"
	"github.com/vuzol-sh/vuzol/internal/upstream"
)

// buildPolicy compiles the policy engine and the redactor from cfg. serve and
// validate share it, so both check exactly the same globs and regexes.
func buildPolicy(cfg *config.Config) (*policy.Evaluator, *policy.Redactor, error) {
	evaluator, err := policy.NewEvaluator(evaluatorConfig(&cfg.Policy))
	if err != nil {
		return nil, nil, fmt.Errorf("build policy: %w", err)
	}
	redactor, err := policy.NewRedactor(cfg.SecretValues(), customPatterns(&cfg.Redaction))
	if err != nil {
		return nil, nil, fmt.Errorf("build redactor: %w", err)
	}
	return evaluator, redactor, nil
}

// implementation is how vuzol introduces itself in MCP handshakes, both to
// the AI client and to every upstream server.
func implementation() *mcp.Implementation {
	return &mcp.Implementation{Name: "vuzol", Version: Version}
}

func evaluatorConfig(cfg *config.PolicyConfig) policy.EvaluatorConfig {
	return policy.EvaluatorConfig{
		DefaultAction: cfg.DefaultAction,
		Allow:         toRules(cfg.Allow),
		Deny:          toRules(cfg.Deny),
	}
}

func customPatterns(cfg *config.RedactionConfig) []policy.Pattern {
	out := make([]policy.Pattern, 0, len(cfg.CustomPatterns))
	for _, pattern := range cfg.CustomPatterns {
		out = append(out, policy.Pattern(pattern))
	}
	return out
}

func toRules(in []config.RuleConfig) []policy.Rule {
	out := make([]policy.Rule, 0, len(in))
	for _, rule := range in {
		out = append(out, policy.Rule(rule))
	}
	return out
}

// serverSpecs turns the name -> server map from config into the list the
// upstream manager expects. The name comes from the map key, and only
// resolved secret values (never env:/file: references) reach the process.
// stderr receives the diagnostics of every upstream process.
func serverSpecs(servers map[string]config.ServerConfig, stderr io.Writer) []upstream.ServerSpec {
	out := make([]upstream.ServerSpec, 0, len(servers))
	for name, server := range servers {
		out = append(out, upstream.ServerSpec{
			Name:    name,
			Command: server.Command,
			Args:    server.Args,
			Secrets: server.ResolvedSecrets,
			Stderr:  stderr,
		})
	}
	return out
}

// evaluatorAdapter lets *policy.Evaluator satisfy proxy.PolicyEvaluator.
// The Decision structs have identical fields, so a plain conversion works.
type evaluatorAdapter struct {
	evaluator *policy.Evaluator
}

func (a evaluatorAdapter) Evaluate(tool string, args map[string]any) proxy.Decision {
	return proxy.Decision(a.evaluator.Evaluate(tool, args))
}

// auditAdapter lets *audit.Logger satisfy proxy.AuditLogger.
type auditAdapter struct {
	logger *audit.Logger
}

func (a auditAdapter) Log(event proxy.AuditEvent) error {
	return a.logger.Log(audit.Event(event))
}

// closeClients closes upstream sessions when proxy.New fails and the proxy
// never took ownership of them. Every close error is kept, tagged with the
// server name.
func closeClients(clients map[string]proxy.UpstreamClient) error {
	var errs []error
	for name, client := range clients {
		if err := client.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close upstream %q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// Compile-time checks: the build breaks here if the proxy contracts drift.
var (
	_ proxy.PolicyEvaluator = evaluatorAdapter{}
	_ proxy.AuditLogger     = auditAdapter{}
	_ proxy.Redactor        = (*policy.Redactor)(nil)
)

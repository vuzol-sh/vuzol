// Package policy decides whether MCP tool calls are allowed and masks secrets
// in text passing through the proxy.
package policy

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Action values accepted in EvaluatorConfig.DefaultAction.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"
)

// Rule matches a namespaced tool name ("server__tool") by glob and,
// optionally, its string arguments by regular expression.
type Rule struct {
	Name      string
	Tool      string
	ArgsRegex string
}

// EvaluatorConfig holds the default action and the allow and deny rules.
type EvaluatorConfig struct {
	DefaultAction string
	Allow         []Rule
	Deny          []Rule
}

// Decision is the outcome of evaluating a single tool call.
type Decision struct {
	Allowed bool
	Rule    string
	Reason  string
}

type compiledRule struct {
	name string
	tool string
	args *regexp.Regexp
}

// Evaluator decides whether tool calls are allowed. It is immutable after
// construction and safe for concurrent use.
type Evaluator struct {
	defaultAllow bool
	allow        []compiledRule
	deny         []compiledRule
}

// Evaluate checks a tool call against deny rules first, then allow rules, and
// falls back to the default action when no rule matches.
func (e *Evaluator) Evaluate(namespacedTool string, args map[string]any) Decision {
	for _, rule := range e.deny {
		if rule.matches(namespacedTool, args) {
			return Decision{Allowed: false, Rule: rule.name, Reason: "matched deny rule"}
		}
	}
	for _, rule := range e.allow {
		if rule.matches(namespacedTool, args) {
			return Decision{Allowed: true, Rule: rule.name, Reason: "matched allow rule"}
		}
	}
	return Decision{Allowed: e.defaultAllow, Reason: "no rule matched, default action applied"}
}

// NewEvaluator validates cfg and compiles its rules once, so Evaluate never
// parses patterns on the hot path.
func NewEvaluator(cfg EvaluatorConfig) (*Evaluator, error) {
	var defaultAllow bool
	switch cfg.DefaultAction {
	case ActionAllow:
		defaultAllow = true
	case ActionDeny:
		defaultAllow = false
	default:
		return nil, fmt.Errorf("invalid default action %q: must be %q or %q", cfg.DefaultAction, ActionAllow, ActionDeny)
	}

	deny, err := compileRules(cfg.Deny)
	if err != nil {
		return nil, err
	}
	allow, err := compileRules(cfg.Allow)
	if err != nil {
		return nil, err
	}

	return &Evaluator{
		defaultAllow: defaultAllow,
		allow:        allow,
		deny:         deny,
	}, nil
}

func compileRules(rules []Rule) ([]compiledRule, error) {
	var compiled []compiledRule

	for _, rule := range rules {
		if strings.TrimSpace(rule.Tool) == "" {
			return nil, fmt.Errorf("rule %q: tool is required", rule.Name)
		}
		if _, err := path.Match(rule.Tool, ""); err != nil {
			return nil, fmt.Errorf("rule %q: invalid tool glob %q: %w", rule.Name, rule.Tool, err)
		}

		cr := compiledRule{name: rule.Name, tool: rule.Tool}
		if rule.ArgsRegex != "" {
			re, err := regexp.Compile(rule.ArgsRegex)
			if err != nil {
				return nil, fmt.Errorf("rule %q: invalid args regex: %w", rule.Name, err)
			}
			cr.args = re
		}
		compiled = append(compiled, cr)
	}
	return compiled, nil
}

// matches reports whether the rule applies to the tool call. A rule without an
// args regex matches on the tool name alone.
func (r compiledRule) matches(tool string, args map[string]any) bool {
	// The glob was validated in compileRules, so Match cannot fail here.
	if ok, _ := path.Match(r.tool, tool); !ok {
		return false
	}
	if r.args == nil {
		return true
	}
	return anyValueMatches(r.args, args)
}

// anyValueMatches walks v recursively and reports whether any scalar value
// matches re. Values are matched raw rather than as serialized JSON, so escaping
// (a newline becoming `\n`) cannot be used to dodge a pattern. Map keys are not
// matched: they are schema field names, not user input.
func anyValueMatches(re *regexp.Regexp, v any) bool {
	switch val := v.(type) {
	case nil:
		return false
	case string:
		return re.MatchString(val)
	case json.Number:
		return re.MatchString(val.String())
	case map[string]any:
		for _, elem := range val {
			if anyValueMatches(re, elem) {
				return true
			}
		}
		return false
	case []any:
		for _, elem := range val {
			if anyValueMatches(re, elem) {
				return true
			}
		}
		return false
	default:
		return re.MatchString(fmt.Sprint(val))
	}
}

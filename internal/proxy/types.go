// Package proxy implements the core MCP security proxy router built on the
// official Model Context Protocol Go SDK.
package proxy

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// NamespaceSeparator joins an upstream server name and tool name in
	// aggregated tool identifiers (e.g., "github__create_issue").
	NamespaceSeparator = "__"

	// DecisionAllow records an allowed tool call in audit events.
	DecisionAllow = "allow"

	// DecisionDeny records a policy-blocked tool call in audit events.
	DecisionDeny = "deny"
)

var validServerName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// Decision represents the outcome of evaluating a tool call against policy.
type Decision struct {
	Allowed bool
	Rule    string
	Reason  string
}

// PolicyEvaluator decides whether a namespaced MCP tool call is permitted.
type PolicyEvaluator interface {
	Evaluate(tool string, args map[string]any) Decision
}

// Redactor masks sensitive values in text and returns the number of
// replacements performed.
type Redactor interface {
	Redact(input string) (output string, count int)
}

// AuditEvent captures the security-relevant details of a single MCP tool call.
type AuditEvent struct {
	Timestamp  time.Time
	Server     string
	Tool       string
	Arguments  map[string]any
	Decision   string
	Rule       string
	Reason     string
	Redactions int
	Duration   time.Duration
	Error      string
}

// AuditLogger persists audit events for handled tool calls.
type AuditLogger interface {
	Log(event AuditEvent) error
}

// UpstreamClient represents a connected upstream MCP server session.
type UpstreamClient interface {
	ListTools(ctx context.Context) ([]*mcp.Tool, error)
	CallTool(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error)
	Close() error
}

// ValidateServerName checks that name is a safe upstream server identifier
// that cannot collide with NamespaceSeparator.
func ValidateServerName(name string) error {
	if !validServerName.MatchString(name) || strings.Contains(name, NamespaceSeparator) {
		return fmt.Errorf("invalid upstream server name %q: must match [a-zA-Z0-9_-]+ and not contain %q", name, NamespaceSeparator)
	}
	return nil
}

// NamespaceTool builds the aggregated MCP tool name "server__tool".
func NamespaceTool(server, tool string) string {
	return server + NamespaceSeparator + tool
}

// SplitToolName splits a namespaced "server__tool" identifier into server and
// upstream tool names. Tool names containing "__" are preserved intact.
func SplitToolName(namespaced string) (server, tool string, ok bool) {
	server, tool, ok = strings.Cut(namespaced, NamespaceSeparator)
	if !ok || server == "" || tool == "" {
		return "", "", false
	}
	return server, tool, true
}

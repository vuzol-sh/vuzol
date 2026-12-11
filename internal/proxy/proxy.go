package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultServerName    = "vuzol"
	defaultServerVersion = "dev"
)

// Options configures a Proxy instance.
type Options struct {
	// Implementation identifies this proxy server during MCP handshakes.
	// Defaults to Name="vuzol", Version="dev".
	Implementation *mcp.Implementation
	// Upstreams maps validated upstream server names to connected clients.
	Upstreams map[string]UpstreamClient
	// Evaluator enforces allow/deny policies before invoking any upstream tool.
	// Required.
	Evaluator PolicyEvaluator
	// Redactor scrubs secrets from upstream responses and errors.
	// Required.
	Redactor Redactor
	// Audit records every tool call decision and outcome.
	// Required.
	Audit AuditLogger
	// ErrWriter receives internal operational warnings (e.g., audit write errors).
	// Defaults to os.Stderr. Never write proxy diagnostics to stdout.
	ErrWriter io.Writer
	// CallTimeout optionally bounds each upstream tools/call invocation.
	// Zero disables the extra timeout.
	CallTimeout time.Duration
	// ListTimeout optionally bounds initial upstream tools/list discovery.
	// Zero disables the extra timeout.
	ListTimeout time.Duration
}

// Proxy is the core MCP security router that aggregates upstream tools under
// server__tool namespacing and enforces policy evaluation, response redaction,
// and audit logging on every tool call.
type Proxy struct {
	server      *mcp.Server
	upstreams   map[string]UpstreamClient
	evaluator   PolicyEvaluator
	redactor    Redactor
	audit       AuditLogger
	errWriter   io.Writer
	callTimeout time.Duration

	closeOnce sync.Once
	closeErr  error
}

// New validates options, discovers tools from all upstream servers concurrently,
// and registers them on the proxy MCP server with server__tool namespacing.
// Discovery is fail-fast: if any upstream fails to list tools, New returns an
// error without starting the server.
func New(ctx context.Context, opts Options) (*Proxy, error) {
	if opts.Evaluator == nil {
		return nil, errors.New("policy evaluator is required")
	}
	if opts.Redactor == nil {
		return nil, errors.New("redactor is required")
	}
	if opts.Audit == nil {
		return nil, errors.New("audit logger is required")
	}

	serverNames := make([]string, 0, len(opts.Upstreams))
	upstreams := make(map[string]UpstreamClient, len(opts.Upstreams))
	for name, client := range opts.Upstreams {
		if err := ValidateServerName(name); err != nil {
			return nil, err
		}
		if client == nil {
			return nil, fmt.Errorf("upstream %q: client is nil", name)
		}
		serverNames = append(serverNames, name)
		upstreams[name] = client
	}
	sort.Strings(serverNames)

	impl := opts.Implementation
	if impl == nil {
		impl = defaultImplementation()
	}

	errWriter := opts.ErrWriter
	if errWriter == nil {
		errWriter = os.Stderr
	}

	server := mcp.NewServer(impl, &mcp.ServerOptions{
		Logger: slog.New(slog.DiscardHandler),
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{},
		},
	})

	p := &Proxy{
		server:      server,
		upstreams:   upstreams,
		evaluator:   opts.Evaluator,
		redactor:    opts.Redactor,
		audit:       opts.Audit,
		errWriter:   errWriter,
		callTimeout: opts.CallTimeout,
	}

	if err := p.discoverAndRegisterTools(ctx, serverNames, opts.ListTimeout); err != nil {
		return nil, err
	}

	return p, nil
}

// Server returns the underlying MCP server. Useful for connecting custom or
// in-memory transports in tests.
func (p *Proxy) Server() *mcp.Server {
	return p.server
}

// Run serves MCP requests over transport until ctx is canceled or the
// downstream client disconnects. If transport is nil, StdioTransport is used.
func (p *Proxy) Run(ctx context.Context, transport mcp.Transport) error {
	if transport == nil {
		transport = &mcp.StdioTransport{}
	}
	return p.server.Run(ctx, transport)
}

// Close closes all registered upstream clients concurrently. It is safe to
// call multiple times.
func (p *Proxy) Close() error {
	p.closeOnce.Do(func() {
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			errs []error
		)
		for name, client := range p.upstreams {
			wg.Add(1)
			go func(serverName string, c UpstreamClient) {
				defer wg.Done()
				if err := c.Close(); err != nil {
					mu.Lock()
					errs = append(errs, fmt.Errorf("close upstream %q: %w", serverName, err))
					mu.Unlock()
				}
			}(name, client)
		}
		wg.Wait()
		p.closeErr = errors.Join(errs...)
	})
	return p.closeErr
}

func (p *Proxy) discoverAndRegisterTools(ctx context.Context, serverNames []string, listTimeout time.Duration) error {
	if len(serverNames) == 0 {
		return nil
	}

	listCtx := ctx
	var cancel context.CancelFunc
	if listTimeout > 0 {
		listCtx, cancel = context.WithTimeout(ctx, listTimeout)
	} else {
		listCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	type discovered struct {
		server string
		tools  []*mcp.Tool
		err    error
	}

	results := make(chan discovered, len(serverNames))
	var wg sync.WaitGroup

	for _, name := range serverNames {
		client := p.upstreams[name]
		wg.Add(1)
		go func(serverName string, c UpstreamClient) {
			defer wg.Done()
			tools, err := c.ListTools(listCtx)
			if err != nil {
				cancel()
				results <- discovered{server: serverName, err: fmt.Errorf("upstream %q: list tools: %w", serverName, err)}
				return
			}
			results <- discovered{server: serverName, tools: tools}
		}(name, client)
	}

	wg.Wait()
	close(results)

	byServer := make(map[string][]*mcp.Tool, len(serverNames))
	var errs []error
	for res := range results {
		if res.err != nil {
			errs = append(errs, res.err)
			continue
		}
		byServer[res.server] = res.tools
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	for _, serverName := range serverNames {
		client := p.upstreams[serverName]
		tools := make([]*mcp.Tool, len(byServer[serverName]))
		copy(tools, byServer[serverName])
		sort.Slice(tools, func(i, j int) bool {
			if tools[i] == nil {
				return true
			}
			if tools[j] == nil {
				return false
			}
			return tools[i].Name < tools[j].Name
		})

		seen := make(map[string]struct{}, len(tools))
		for _, tool := range tools {
			if tool == nil || strings.TrimSpace(tool.Name) == "" {
				return fmt.Errorf("upstream %q: returned tool with empty name", serverName)
			}
			if _, dup := seen[tool.Name]; dup {
				return fmt.Errorf("upstream %q: duplicate tool %q", serverName, tool.Name)
			}
			seen[tool.Name] = struct{}{}

			namespaced := NamespaceTool(serverName, tool.Name)
			cloned := cloneAndNormalizeTool(tool, namespaced)
			handler := p.makeToolHandler(serverName, tool.Name, namespaced, client)
			if err := addToolSafe(p.server, cloned, handler); err != nil {
				return fmt.Errorf("upstream %q: register tool %q: %w", serverName, tool.Name, err)
			}
		}
	}

	return nil
}

func (p *Proxy) makeToolHandler(serverName, upstreamTool, namespacedTool string, client UpstreamClient) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()

		var rawArgs json.RawMessage
		var meta mcp.Meta
		if req != nil && req.Params != nil {
			rawArgs = req.Params.Arguments
			meta = req.Params.Meta
		}

		args, err := parseArguments(rawArgs)
		if err != nil {
			errMsg := err.Error()
			p.logAudit(AuditEvent{
				Timestamp: start.UTC(),
				Server:    serverName,
				Tool:      namespacedTool,
				Decision:  DecisionDeny,
				Reason:    "invalid tool arguments",
				Duration:  time.Since(start),
				Error:     errMsg,
			})
			return nil, &jsonrpc.Error{
				Code:    jsonrpc.CodeInvalidParams,
				Message: errMsg,
			}
		}

		decision := p.evaluator.Evaluate(namespacedTool, args)
		if !decision.Allowed {
			reason := formatBlockedMessage(namespacedTool, decision)
			p.logAudit(AuditEvent{
				Timestamp: start.UTC(),
				Server:    serverName,
				Tool:      namespacedTool,
				Arguments: args,
				Decision:  DecisionDeny,
				Rule:      decision.Rule,
				Reason:    decision.Reason,
				Duration:  time.Since(start),
				Error:     reason,
			})
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{
					&mcp.TextContent{Text: reason},
				},
			}, nil
		}

		callCtx := ctx
		var cancel context.CancelFunc
		if p.callTimeout > 0 {
			callCtx, cancel = context.WithTimeout(ctx, p.callTimeout)
			defer cancel()
		}

		// Forward the canonicalized arguments map inspected by policy.Evaluate
		// rather than raw JSON bytes to prevent duplicate-key parser differentials.
		res, callErr := client.CallTool(callCtx, &mcp.CallToolParams{
			Meta:      meta,
			Name:      upstreamTool,
			Arguments: args,
		})
		if callErr != nil {
			redactedMsg, errRedactions, redactedErr := redactError(p.redactor, callErr)
			p.logAudit(AuditEvent{
				Timestamp:  start.UTC(),
				Server:     serverName,
				Tool:       namespacedTool,
				Arguments:  args,
				Decision:   DecisionAllow,
				Rule:       decision.Rule,
				Reason:     decision.Reason,
				Redactions: errRedactions,
				Duration:   time.Since(start),
				Error:      redactedMsg,
			})
			return nil, redactedErr
		}

		redactedRes, redactions := redactCallToolResult(p.redactor, res)
		p.logAudit(AuditEvent{
			Timestamp:  start.UTC(),
			Server:     serverName,
			Tool:       namespacedTool,
			Arguments:  args,
			Decision:   DecisionAllow,
			Rule:       decision.Rule,
			Reason:     decision.Reason,
			Redactions: redactions,
			Duration:   time.Since(start),
		})

		return redactedRes, nil
	}
}

func (p *Proxy) logAudit(event AuditEvent) {
	if err := p.audit.Log(event); err != nil {
		_, _ = fmt.Fprintf(p.errWriter, "vuzol: audit log error: %v\n", err)
	}
}

func parseArguments(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}

	var args map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&args); err != nil {
		return nil, fmt.Errorf("invalid tool arguments: %w", err)
	}

	// Ensure there is no trailing garbage after the JSON object.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid tool arguments: unexpected trailing data")
	}

	if args == nil {
		return map[string]any{}, nil
	}
	return args, nil
}

func formatBlockedMessage(tool string, decision Decision) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tool call %q blocked by policy", tool)
	if decision.Rule != "" {
		fmt.Fprintf(&b, " (rule: %s)", decision.Rule)
	}
	if decision.Reason != "" {
		fmt.Fprintf(&b, ": %s", decision.Reason)
	}
	return b.String()
}

func cloneAndNormalizeTool(t *mcp.Tool, namespacedName string) *mcp.Tool {
	cp := *t
	cp.Name = namespacedName
	if cp.InputSchema == nil {
		cp.InputSchema = map[string]any{"type": "object"}
	}
	return &cp
}

func addToolSafe(server *mcp.Server, tool *mcp.Tool, handler mcp.ToolHandler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("invalid tool schema: %v", r)
		}
	}()
	server.AddTool(tool, handler)
	return nil
}

func defaultImplementation() *mcp.Implementation {
	return &mcp.Implementation{
		Name:    defaultServerName,
		Version: defaultServerVersion,
	}
}

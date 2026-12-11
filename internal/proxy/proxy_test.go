package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/vuzol-sh/vuzol/internal/proxy"
	"github.com/vuzol-sh/vuzol/internal/upstream"
)

// TestHelperMCPServer runs a minimal stdio MCP server when invoked as a child
// process by TestConnectManagerStdioIntegration.
func TestHelperMCPServer(_ *testing.T) {
	if os.Getenv("VUZOL_TEST_MCP_HELPER") != "1" {
		return
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: "helper-mcp", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{
		Name:        "whoami",
		Description: "Returns configured server secret",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: "token=" + os.Getenv("HELPER_SECRET")},
			},
		}, nil
	})

	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		fmt.Fprintf(os.Stderr, "helper server error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// --- Test doubles ---

type stubEvaluator struct {
	fn func(tool string, args map[string]any) proxy.Decision

	mu    sync.Mutex
	calls []evalCall
}

type evalCall struct {
	tool string
	args map[string]any
}

func (e *stubEvaluator) Evaluate(tool string, args map[string]any) proxy.Decision {
	e.mu.Lock()
	e.calls = append(e.calls, evalCall{tool: tool, args: args})
	e.mu.Unlock()
	if e.fn != nil {
		return e.fn(tool, args)
	}
	return proxy.Decision{Allowed: true}
}

func (e *stubEvaluator) lastCall() (evalCall, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.calls) == 0 {
		return evalCall{}, false
	}
	return e.calls[len(e.calls)-1], true
}

type replaceRedactor struct {
	secrets []string
}

func (r *replaceRedactor) Redact(input string) (string, int) {
	out := input
	count := 0
	for _, s := range r.secrets {
		if s == "" {
			continue
		}
		if n := strings.Count(out, s); n > 0 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
			count += n
		}
	}
	return out, count
}

type recordingAudit struct {
	mu     sync.Mutex
	events []proxy.AuditEvent
	err    error
}

func (a *recordingAudit) Log(event proxy.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
	return a.err
}

func (a *recordingAudit) snapshot() []proxy.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	cp := make([]proxy.AuditEvent, len(a.events))
	copy(cp, a.events)
	return cp
}

type fakeUpstream struct {
	tools      []*mcp.Tool
	listErr    error
	callFn     func(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error)
	callCount  atomic.Int64
	closeCount atomic.Int64
}

func (f *fakeUpstream) ListTools(_ context.Context) ([]*mcp.Tool, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.tools, nil
}

func (f *fakeUpstream) CallTool(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	f.callCount.Add(1)
	if f.callFn != nil {
		return f.callFn(ctx, params)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "ok"}},
	}, nil
}

func (f *fakeUpstream) Close() error {
	f.closeCount.Add(1)
	return nil
}

// connectInMemoryUpstream attaches an *mcp.Server to a proxy.MCPUpstream over an
// in-memory transport pair and registers cleanup on t.
func connectInMemoryUpstream(ctx context.Context, t *testing.T, name string, srv *mcp.Server) *proxy.MCPUpstream {
	t.Helper()

	srvTransport, cliTransport := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, srvTransport, nil)
	if err != nil {
		t.Fatalf("connect mock upstream server %q: %v", name, err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	up, err := proxy.ConnectUpstream(ctx, name, cliTransport, nil)
	if err != nil {
		t.Fatalf("ConnectUpstream(%q): %v", name, err)
	}
	t.Cleanup(func() { _ = up.Close() })
	return up
}

// connectClientToProxy connects an official MCP Client to p over in-memory
// transports and registers cleanup on t.
func connectClientToProxy(ctx context.Context, t *testing.T, p *proxy.Proxy) *mcp.ClientSession {
	t.Helper()

	srvTransport, cliTransport := mcp.NewInMemoryTransports()
	ss, err := p.Server().Connect(ctx, srvTransport, nil)
	if err != nil {
		t.Fatalf("proxy server connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, cliTransport, nil)
	if err != nil {
		t.Fatalf("test client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// --- Tests ---

func TestNamingHelpers(t *testing.T) {
	if got := proxy.NamespaceTool("github", "create_issue"); got != "github__create_issue" {
		t.Fatalf("NamespaceTool() = %q, want %q", got, "github__create_issue")
	}

	srv, tool, ok := proxy.SplitToolName("postgres__query__v2")
	if !ok || srv != "postgres" || tool != "query__v2" {
		t.Fatalf("SplitToolName() = (%q, %q, %v), want (postgres, query__v2, true)", srv, tool, ok)
	}

	for _, bad := range []string{"", "noseparator", "__leading", "trailing__"} {
		if _, _, ok := proxy.SplitToolName(bad); ok {
			t.Errorf("SplitToolName(%q) unexpectedly succeeded", bad)
		}
	}

	if err := proxy.ValidateServerName("github-prod_1"); err != nil {
		t.Errorf("ValidateServerName valid name failed: %v", err)
	}
	for _, bad := range []string{"", "bad__name", "has space", "slash/name"} {
		if err := proxy.ValidateServerName(bad); err == nil {
			t.Errorf("ValidateServerName(%q) expected error", bad)
		}
	}
}

func TestProxyAggregationAndRouting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var (
		ghCalled   atomic.Int64
		pgCalled   atomic.Int64
		lastPGTool string
		lastPGArgs map[string]any
		mu         sync.Mutex
	)

	ghServer := mcp.NewServer(&mcp.Implementation{Name: "github", Version: "1.0"}, nil)
	ghServer.AddTool(&mcp.Tool{
		Name:        "create_issue",
		Description: "Creates a GitHub issue",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ghCalled.Add(1)
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: fmt.Sprintf("github:%s:%s", req.Params.Name, string(req.Params.Arguments))},
			},
		}, nil
	})

	pgServer := mcp.NewServer(&mcp.Implementation{Name: "postgres", Version: "1.0"}, nil)
	pgServer.AddTool(&mcp.Tool{
		Name:        "query__v2",
		Description: "Runs a SQL query",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		pgCalled.Add(1)
		var args map[string]any
		_ = json.Unmarshal(req.Params.Arguments, &args)
		mu.Lock()
		lastPGTool = req.Params.Name
		lastPGArgs = args
		mu.Unlock()
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "rows=42"}},
		}, nil
	})

	eval := &stubEvaluator{
		fn: func(_ string, _ map[string]any) proxy.Decision {
			return proxy.Decision{Allowed: true, Rule: "allow-all"}
		},
	}
	audit := &recordingAudit{}

	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: map[string]proxy.UpstreamClient{
			"postgres": connectInMemoryUpstream(ctx, t, "postgres", pgServer),
			"github":   connectInMemoryUpstream(ctx, t, "github", ghServer),
		},
		Evaluator: eval,
		Redactor:  &replaceRedactor{},
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}
	defer func() { _ = p.Close() }()

	client := connectClientToProxy(ctx, t, p)

	listRes, err := client.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error: %v", err)
	}
	if len(listRes.Tools) != 2 {
		t.Fatalf("ListTools() returned %d tools, want 2", len(listRes.Tools))
	}

	gotNames := map[string]bool{}
	for _, tool := range listRes.Tools {
		gotNames[tool.Name] = true
	}
	if !gotNames["github__create_issue"] || !gotNames["postgres__query__v2"] {
		t.Fatalf("unexpected tool names: %v", gotNames)
	}

	res, err := client.CallTool(ctx, &mcp.CallToolParams{
		Name:      "postgres__query__v2",
		Arguments: map[string]any{"sql": "SELECT 1", "id": 9007199254740993},
	})
	if err != nil {
		t.Fatalf("CallTool(postgres__query__v2) error: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected non-error result, got IsError=true")
	}
	if got := res.Content[0].(*mcp.TextContent).Text; got != "rows=42" {
		t.Fatalf("result text = %q, want %q", got, "rows=42")
	}

	if pgCalled.Load() != 1 || ghCalled.Load() != 0 {
		t.Fatalf("unexpected upstream call counts: pg=%d gh=%d", pgCalled.Load(), ghCalled.Load())
	}

	mu.Lock()
	if lastPGTool != "query__v2" {
		t.Fatalf("upstream received tool name %q, want %q", lastPGTool, "query__v2")
	}
	if lastPGArgs["sql"] != "SELECT 1" {
		t.Fatalf("upstream received sql=%v, want SELECT 1", lastPGArgs["sql"])
	}
	mu.Unlock()

	lastEval, ok := eval.lastCall()
	if !ok {
		t.Fatalf("evaluator was not called")
	}
	if lastEval.tool != "postgres__query__v2" {
		t.Fatalf("evaluator received tool %q, want %q", lastEval.tool, "postgres__query__v2")
	}
	if num, ok := lastEval.args["id"].(json.Number); !ok || num.String() != "9007199254740993" {
		t.Fatalf("evaluator id arg = %#v (%T), want json.Number(9007199254740993)", lastEval.args["id"], lastEval.args["id"])
	}

	events := audit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Server != "postgres" || ev.Tool != "postgres__query__v2" || ev.Decision != proxy.DecisionAllow || ev.Rule != "allow-all" || ev.Redactions != 0 || ev.Error != "" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
}

func TestProxyBlockedCallDoesNotInvokeUpstream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	up := &fakeUpstream{
		tools: []*mcp.Tool{
			{
				Name:        "delete_repo",
				InputSchema: map[string]any{"type": "object"},
			},
		},
	}

	eval := &stubEvaluator{
		fn: func(tool string, _ map[string]any) proxy.Decision {
			if tool == "github__delete_repo" {
				return proxy.Decision{
					Allowed: false,
					Rule:    "deny-destructive-github",
					Reason:  "repository deletion is forbidden",
				}
			}
			return proxy.Decision{Allowed: true}
		},
	}
	audit := &recordingAudit{}

	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: map[string]proxy.UpstreamClient{"github": up},
		Evaluator: eval,
		Redactor:  &replaceRedactor{},
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}

	client := connectClientToProxy(ctx, t, p)

	res, err := client.CallTool(ctx, &mcp.CallToolParams{
		Name:      "github__delete_repo",
		Arguments: map[string]any{"repo": "vuzol"},
	})
	if err != nil {
		t.Fatalf("CallTool() unexpected protocol error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected CallToolResult.IsError = true for blocked call")
	}
	if up.callCount.Load() != 0 {
		t.Fatalf("upstream was called %d times, want 0", up.callCount.Load())
	}

	if len(res.Content) != 1 {
		t.Fatalf("expected 1 content block, got %d", len(res.Content))
	}
	msg := res.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{"github__delete_repo", "deny-destructive-github", "repository deletion is forbidden"} {
		if !strings.Contains(msg, want) {
			t.Errorf("blocked error message %q missing %q", msg, want)
		}
	}

	events := audit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Decision != proxy.DecisionDeny || ev.Rule != "deny-destructive-github" || ev.Reason != "repository deletion is forbidden" || ev.Server != "github" {
		t.Fatalf("unexpected deny audit event: %+v", ev)
	}
}

func TestProxyRedactsAllResponseSurfaces(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const (
		secretToken = "ghp_superSecretToken123456"
		secretDBPwd = "s3cr3tDbPass!"
	)
	imgBytes := []byte{0x89, 0x50, 0x4e, 0x47}

	up := &fakeUpstream{
		tools: []*mcp.Tool{
			{
				Name:        "fetch",
				InputSchema: map[string]any{"type": "object"},
			},
		},
		callFn: func(_ context.Context, _ *mcp.CallToolParams) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{
					&mcp.TextContent{Text: "token=" + secretToken + " and again " + secretToken},
					&mcp.EmbeddedResource{
						Resource: &mcp.ResourceContents{
							URI:  "postgres://admin:" + secretDBPwd + "@db.local/app",
							Text: "config uses " + secretToken,
						},
					},
					&mcp.ResourceLink{
						URI:         "postgres://admin:" + secretDBPwd + "@db.local/read",
						Name:        "link",
						Description: "uses " + secretToken,
					},
					&mcp.ImageContent{
						MIMEType: "image/png",
						Data:     imgBytes,
					},
				},
				StructuredContent: map[string]any{
					"nested": map[string]any{
						"auth": secretToken,
					},
					"items": []any{"ok", "pwd=" + secretDBPwd},
				},
				Meta: mcp.Meta{
					"trace": "bearer " + secretToken,
				},
			}, nil
		},
	}

	audit := &recordingAudit{}
	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: map[string]proxy.UpstreamClient{"svc": up},
		Evaluator: &stubEvaluator{},
		Redactor:  &replaceRedactor{secrets: []string{secretToken, secretDBPwd}},
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}

	client := connectClientToProxy(ctx, t, p)

	res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "svc__fetch"})
	if err != nil {
		t.Fatalf("CallTool() error: %v", err)
	}

	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	wire := string(encoded)
	if strings.Contains(wire, secretToken) || strings.Contains(wire, secretDBPwd) {
		t.Fatalf("secret leaked in redacted response: %s", wire)
	}

	// Verify text content was redacted.
	txt := res.Content[0].(*mcp.TextContent).Text
	if txt != "token=[REDACTED] and again [REDACTED]" {
		t.Fatalf("TextContent = %q", txt)
	}

	// Verify embedded resource URI and text were redacted.
	emb := res.Content[1].(*mcp.EmbeddedResource).Resource
	if emb.URI != "postgres://admin:[REDACTED]@db.local/app" || emb.Text != "config uses [REDACTED]" {
		t.Fatalf("EmbeddedResource = %+v", emb)
	}

	// Verify image binary bytes were preserved intact.
	img := res.Content[3].(*mcp.ImageContent)
	if !bytes.Equal(img.Data, imgBytes) {
		t.Fatalf("ImageContent data corrupted: got %x, want %x", img.Data, imgBytes)
	}

	// Verify structured content was redacted.
	sc, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("StructuredContent type = %T, want map[string]any", res.StructuredContent)
	}
	nested := sc["nested"].(map[string]any)
	if nested["auth"] != "[REDACTED]" {
		t.Fatalf("StructuredContent.nested.auth = %v, want [REDACTED]", nested["auth"])
	}

	// Total redactions: 2 (text) + 2 (embedded) + 2 (resource link) + 2 (structured) + 1 (meta) = 9.
	events := audit.snapshot()
	if len(events) != 1 || events[0].Redactions != 9 {
		t.Fatalf("audit redactions = %+v, want 9", events)
	}
}

func TestProxyRedactsUpstreamErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const leakedValue = "fixture-cred-value-9999"

	up := &fakeUpstream{
		tools: []*mcp.Tool{
			{Name: "fail_wire", InputSchema: map[string]any{"type": "object"}},
		},
		callFn: func(_ context.Context, _ *mcp.CallToolParams) (*mcp.CallToolResult, error) {
			return nil, &jsonrpc.Error{
				Code:    jsonrpc.CodeInternalError,
				Message: "upstream auth failed for " + leakedValue,
				Data:    json.RawMessage(`{"leaked":"` + leakedValue + `"}`),
			}
		},
	}

	audit := &recordingAudit{}
	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: map[string]proxy.UpstreamClient{"api": up},
		Evaluator: &stubEvaluator{},
		Redactor:  &replaceRedactor{secrets: []string{leakedValue}},
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}

	client := connectClientToProxy(ctx, t, p)

	_, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "api__fail_wire"})
	if err == nil {
		t.Fatalf("expected error from failing upstream tool")
	}
	if strings.Contains(err.Error(), leakedValue) {
		t.Fatalf("secret leaked in returned error: %v", err)
	}

	var wireErr *jsonrpc.Error
	if errors.As(err, &wireErr) && strings.Contains(string(wireErr.Data), leakedValue) {
		t.Fatalf("secret leaked in jsonrpc.Error.Data: %s", string(wireErr.Data))
	}

	events := audit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	if strings.Contains(events[0].Error, leakedValue) {
		t.Fatalf("secret leaked in audit error: %q", events[0].Error)
	}
	if events[0].Redactions != 2 {
		t.Fatalf("audit redactions = %d, want 2", events[0].Redactions)
	}
}

func TestProxyAuditErrorDoesNotBreakSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var errBuf bytes.Buffer
	up := &fakeUpstream{
		tools: []*mcp.Tool{
			{Name: "ping", InputSchema: map[string]any{"type": "object"}},
		},
	}
	audit := &recordingAudit{err: errors.New("disk full")}

	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: map[string]proxy.UpstreamClient{"sys": up},
		Evaluator: &stubEvaluator{},
		Redactor:  &replaceRedactor{},
		Audit:     audit,
		ErrWriter: &errBuf,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}

	client := connectClientToProxy(ctx, t, p)
	res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "sys__ping"})
	if err != nil {
		t.Fatalf("CallTool() unexpected error when audit fails: %v", err)
	}
	if res.IsError || res.Content[0].(*mcp.TextContent).Text != "ok" {
		t.Fatalf("unexpected response: %+v", res)
	}
	if !strings.Contains(errBuf.String(), "disk full") {
		t.Fatalf("expected warning in ErrWriter, got %q", errBuf.String())
	}
}

func TestProxyValidationAndFailFast(t *testing.T) {
	ctx := context.Background()

	t.Run("missing required dependencies", func(t *testing.T) {
		cases := []proxy.Options{
			{Redactor: &replaceRedactor{}, Audit: &recordingAudit{}},
			{Evaluator: &stubEvaluator{}, Audit: &recordingAudit{}},
			{Evaluator: &stubEvaluator{}, Redactor: &replaceRedactor{}},
		}
		for i, opts := range cases {
			if _, err := proxy.New(ctx, opts); err == nil {
				t.Errorf("case %d: expected error for missing dependency", i)
			}
		}
	})

	t.Run("invalid server name rejected", func(t *testing.T) {
		_, err := proxy.New(ctx, proxy.Options{
			Upstreams: map[string]proxy.UpstreamClient{"bad__srv": &fakeUpstream{}},
			Evaluator: &stubEvaluator{},
			Redactor:  &replaceRedactor{},
			Audit:     &recordingAudit{},
		})
		if err == nil {
			t.Fatalf("expected error for server name containing __")
		}
	})

	t.Run("upstream list failure fails fast", func(t *testing.T) {
		_, err := proxy.New(ctx, proxy.Options{
			Upstreams: map[string]proxy.UpstreamClient{
				"good": &fakeUpstream{tools: []*mcp.Tool{{Name: "ok"}}},
				"bad":  &fakeUpstream{listErr: errors.New("connection refused")},
			},
			Evaluator: &stubEvaluator{},
			Redactor:  &replaceRedactor{},
			Audit:     &recordingAudit{},
		})
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("expected fail-fast list error, got: %v", err)
		}
	})

	t.Run("nil input schema normalized safely", func(t *testing.T) {
		p, err := proxy.New(ctx, proxy.Options{
			Upstreams: map[string]proxy.UpstreamClient{
				"svc": &fakeUpstream{tools: []*mcp.Tool{{Name: "no_schema", InputSchema: nil}}},
			},
			Evaluator: &stubEvaluator{},
			Redactor:  &replaceRedactor{},
			Audit:     &recordingAudit{},
		})
		if err != nil {
			t.Fatalf("expected nil InputSchema to be normalized, got error: %v", err)
		}
		_ = p.Close()
	})

	t.Run("invalid non-object input schema returns error instead of panicking", func(t *testing.T) {
		_, err := proxy.New(ctx, proxy.Options{
			Upstreams: map[string]proxy.UpstreamClient{
				"svc": &fakeUpstream{
					tools: []*mcp.Tool{
						{Name: "broken", InputSchema: map[string]any{"type": "string"}},
					},
				},
			},
			Evaluator: &stubEvaluator{},
			Redactor:  &replaceRedactor{},
			Audit:     &recordingAudit{},
		})
		if err == nil {
			t.Fatalf("expected error for non-object tool input schema")
		}
	})
}

func TestProxyCallTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	up := &fakeUpstream{
		tools: []*mcp.Tool{{Name: "slow", InputSchema: map[string]any{"type": "object"}}},
		callFn: func(callCtx context.Context, _ *mcp.CallToolParams) (*mcp.CallToolResult, error) {
			<-callCtx.Done()
			return nil, callCtx.Err()
		},
	}

	p, err := proxy.New(ctx, proxy.Options{
		Upstreams:   map[string]proxy.UpstreamClient{"slowsrv": up},
		Evaluator:   &stubEvaluator{},
		Redactor:    &replaceRedactor{},
		Audit:       &recordingAudit{},
		CallTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}

	client := connectClientToProxy(ctx, t, p)
	_, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "slowsrv__slow"})
	if err == nil {
		t.Fatalf("expected timeout error from slow upstream")
	}
}

func TestProxyConcurrentCallsRaceFree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const secret = "tok_concurrent_secret"
	up := &fakeUpstream{
		tools: []*mcp.Tool{
			{Name: "echo", InputSchema: map[string]any{"type": "object"}},
			{Name: "denyme", InputSchema: map[string]any{"type": "object"}},
		},
		callFn: func(_ context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: params.Name + ":" + secret}},
			}, nil
		},
	}

	eval := &stubEvaluator{
		fn: func(tool string, _ map[string]any) proxy.Decision {
			return proxy.Decision{Allowed: tool != "worker__denyme"}
		},
	}
	audit := &recordingAudit{}

	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: map[string]proxy.UpstreamClient{"worker": up},
		Evaluator: eval,
		Redactor:  &replaceRedactor{secrets: []string{secret}},
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}

	client := connectClientToProxy(ctx, t, p)

	const goroutines = 20
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)

	for i := range goroutines {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			toolName := "worker__echo"
			if idx%2 == 1 {
				toolName = "worker__denyme"
			}
			res, err := client.CallTool(ctx, &mcp.CallToolParams{
				Name:      toolName,
				Arguments: map[string]any{"n": idx},
			})
			if err != nil {
				errs <- fmt.Errorf("call %d (%s): %w", idx, toolName, err)
				return
			}
			if idx%2 == 1 {
				if !res.IsError {
					errs <- fmt.Errorf("call %d expected IsError=true", idx)
				}
				return
			}
			txt := res.Content[0].(*mcp.TextContent).Text
			if txt != "echo:[REDACTED]" {
				errs <- fmt.Errorf("call %d got %q, want echo:[REDACTED]", idx, txt)
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got := len(audit.snapshot()); got != goroutines {
		t.Fatalf("audit event count = %d, want %d", got, goroutines)
	}
}

func TestConnectManagerStdioIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const secret = "super-isolated-stdio-secret"

	mgr, err := upstream.NewManager([]upstream.ServerSpec{
		{
			Name:    "helper",
			Command: os.Args[0],
			Args:    []string{"-test.run=^TestHelperMCPServer$"},
			Secrets: map[string]string{
				"VUZOL_TEST_MCP_HELPER": "1",
				"HELPER_SECRET":         secret,
			},
		},
	})
	if err != nil {
		t.Fatalf("upstream.NewManager() error: %v", err)
	}
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("mgr.Start() error: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	clients, err := proxy.ConnectManager(ctx, mgr, nil)
	if err != nil {
		t.Fatalf("ConnectManager() error: %v", err)
	}

	audit := &recordingAudit{}
	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: clients,
		Evaluator: &stubEvaluator{},
		Redactor:  &replaceRedactor{secrets: []string{secret}},
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}
	defer func() { _ = p.Close() }()

	client := connectClientToProxy(ctx, t, p)

	res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "helper__whoami"})
	if err != nil {
		t.Fatalf("CallTool(helper__whoami) error: %v", err)
	}
	got := res.Content[0].(*mcp.TextContent).Text
	if got != "token=[REDACTED]" {
		t.Fatalf("helper__whoami = %q, want %q", got, "token=[REDACTED]")
	}

	events := audit.snapshot()
	if len(events) != 1 || events[0].Redactions != 1 {
		t.Fatalf("unexpected audit events: %+v", events)
	}
}

func TestProxyRejectsNonObjectArguments(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	up := &fakeUpstream{
		tools: []*mcp.Tool{
			{Name: "exec", InputSchema: map[string]any{"type": "object"}},
		},
	}
	audit := &recordingAudit{}

	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: map[string]proxy.UpstreamClient{"sh": up},
		Evaluator: &stubEvaluator{},
		Redactor:  &replaceRedactor{},
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}

	client := connectClientToProxy(ctx, t, p)
	_, err = client.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sh__exec",
		Arguments: []string{"not", "an", "object"},
	})
	if err == nil {
		t.Fatalf("expected invalid params error for non-object arguments")
	}
	if up.callCount.Load() != 0 {
		t.Fatalf("upstream called %d times on invalid arguments, want 0", up.callCount.Load())
	}

	events := audit.snapshot()
	if len(events) != 1 || events[0].Decision != proxy.DecisionDeny {
		t.Fatalf("expected deny audit event for invalid arguments, got: %+v", events)
	}
}

func TestConnectManagerUnstartedFailsFast(t *testing.T) {
	mgr, err := upstream.NewManager([]upstream.ServerSpec{
		{
			Name:    "unstarted",
			Command: os.Args[0],
		},
	})
	if err != nil {
		t.Fatalf("upstream.NewManager() error: %v", err)
	}

	if _, err := proxy.ConnectManager(context.Background(), mgr, nil); err == nil {
		t.Fatalf("expected error when connecting to unstarted upstream manager")
	}
}

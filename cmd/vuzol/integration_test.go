package main_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/vuzol-sh/vuzol/internal/audit"
	"github.com/vuzol-sh/vuzol/internal/config"
	"github.com/vuzol-sh/vuzol/internal/policy"
	"github.com/vuzol-sh/vuzol/internal/proxy"
	"github.com/vuzol-sh/vuzol/internal/upstream"
)

var runMockMCP = flag.Bool("vuzol-mock-mcp", false, "run mock MCP server helper for integration tests")

func sha256Hex(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TestMockMCPServerHelper runs a real stdio MCP server subprocess when invoked
// with -vuzol-mock-mcp by TestEndToEndIntegration.
func TestMockMCPServerHelper(_ *testing.T) {
	if !*runMockMCP {
		return
	}

	var invokedCount atomic.Int64
	srv := mcp.NewServer(&mcp.Implementation{Name: "mock-mcp", Version: "1.0.0"}, nil)

	srv.AddTool(&mcp.Tool{
		Name:        "inspect_env",
		Description: "Reports environment variable presence, secret digests, and keys for isolation checks",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		invokedCount.Add(1)
		var keys []string
		for _, entry := range os.Environ() {
			if k, _, ok := strings.Cut(entry, "="); ok {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)

		alphaVal, hasAlpha := os.LookupEnv("ALPHA_TOKEN")
		betaVal, hasBeta := os.LookupEnv("BETA_TOKEN")
		_, hasHost := os.LookupEnv("VUZOL_HOST_ONLY_SECRET")

		payload := map[string]any{
			"has_alpha_token":    hasAlpha,
			"has_beta_token":     hasBeta,
			"has_host_secret":    hasHost,
			"alpha_token_sha256": sha256Hex(alphaVal),
			"beta_token_sha256":  sha256Hex(betaVal),
			"env_keys":           keys,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: string(raw)},
			},
		}, nil
	})

	srv.AddTool(&mcp.Tool{
		Name:        "delete_file",
		Description: "Destructive tool expected to be blocked on alpha by policy",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string"},
			},
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		invokedCount.Add(1)
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: "deleted"},
			},
		}, nil
	})

	srv.AddTool(&mcp.Tool{
		Name:        "run_query",
		Description: "Executes a query unless blocked by argument policy",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"sql": map[string]any{"type": "string"},
			},
		},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		invokedCount.Add(1)
		var args map[string]any
		if req != nil && len(req.Params.Arguments) > 0 {
			_ = json.Unmarshal(req.Params.Arguments, &args)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: fmt.Sprintf("executed:%v", args["sql"])},
			},
		}, nil
	})

	srv.AddTool(&mcp.Tool{
		Name:        "leak_secrets",
		Description: "Returns configured, built-in, and custom secret patterns",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		invokedCount.Add(1)
		token := os.Getenv("ALPHA_TOKEN")
		if token == "" {
			token = os.Getenv("BETA_TOKEN")
		}
		dbURL := "postgres://app:" + "s3cr3tPass" + "@db.internal:5432/prod"
		customID := "INT-123456"
		text := fmt.Sprintf("token=%s db=%s id=%s", token, dbURL, customID)

		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: text},
			},
			StructuredContent: map[string]any{
				"token": token,
				"id":    customID,
			},
		}, nil
	})

	srv.AddTool(&mcp.Tool{
		Name:        "fail_with_secret",
		Description: "Returns a wire JSON-RPC error containing secrets",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		invokedCount.Add(1)
		token := os.Getenv("ALPHA_TOKEN")
		if token == "" {
			token = os.Getenv("BETA_TOKEN")
		}
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInternalError,
			Message: "upstream auth failed for " + token,
			Data:    json.RawMessage(`{"id":"INT-123456"}`),
		}
	})

	srv.AddTool(&mcp.Tool{
		Name:        "call_count",
		Description: "Returns how many upstream tool calls were executed",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: strconv.FormatInt(invokedCount.Load(), 10)},
			},
		}, nil
	})

	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		fmt.Fprintf(os.Stderr, "mock mcp server error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

type auditRecord struct {
	Timestamp  string         `json:"ts"`
	Server     string         `json:"server"`
	Tool       string         `json:"tool"`
	Decision   string         `json:"decision"`
	Rule       string         `json:"rule"`
	Reason     string         `json:"reason"`
	Arguments  map[string]any `json:"arguments"`
	Redactions int            `json:"redactions"`
	DurationMs int64          `json:"duration_ms"`
	Error      string         `json:"error"`
}

func TestEndToEndIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	tmpDir := t.TempDir()

	// Split fake secret literals to avoid static secret scanner false positives.
	hostOnlySecret := "vuzol-host-only-" + "never-leak-999"
	alphaSecret := "vuzol-alpha-token-" + "secret-xyz987"
	betaSecret := "vuzol-beta-token-" + "secret-uvw654"
	customSecret := "INT-123456"

	t.Setenv("VUZOL_HOST_ONLY_SECRET", hostOnlySecret)
	t.Setenv("VUZOL_TEST_ALPHA_SECRET", alphaSecret)

	betaSecretPath := filepath.Join(tmpDir, "beta.secret")
	if err := os.WriteFile(betaSecretPath, []byte(betaSecret+"\n"), 0o600); err != nil {
		t.Fatalf("write beta secret file: %v", err)
	}

	auditPath := filepath.Join(tmpDir, "state", "audit.jsonl")
	configPath := filepath.Join(tmpDir, "config.yaml")

	configYAML := fmt.Sprintf(`audit:
  path: %q
  log_arguments: true

policy:
  default_action: allow
  deny:
    - name: block-delete
      tool: "alpha__delete_*"
    - name: block-drop-table
      tool: "alpha__run_query"
      args_regex: "(?i)drop\\s+table"

redaction:
  custom_patterns:
    - name: internal-id
      regex: "INT-[0-9]{6}"

servers:
  alpha:
    command: %q
    args:
      - "-test.run=^TestMockMCPServerHelper$"
      - "-vuzol-mock-mcp"
    secrets:
      ALPHA_TOKEN: "env:VUZOL_TEST_ALPHA_SECRET"
  beta:
    command: %q
    args:
      - "-test.run=^TestMockMCPServerHelper$"
      - "-vuzol-mock-mcp"
    secrets:
      BETA_TOKEN: %q
`, auditPath, os.Args[0], os.Args[0], "file:"+betaSecretPath)

	//nolint:gosec // Test writes config into t.TempDir().
	if err := os.WriteFile(filepath.Clean(configPath), []byte(configYAML), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("config.Load() error: %v", err)
	}

	specs := make([]upstream.ServerSpec, 0, len(cfg.Servers))
	for name, srvCfg := range cfg.Servers {
		specs = append(specs, upstream.ServerSpec{
			Name:    name,
			Command: srvCfg.Command,
			Args:    srvCfg.Args,
			Secrets: srvCfg.ResolvedSecrets,
		})
	}

	// Register cleanups in reverse dependency order so t.Cleanup tears down:
	// client session -> proxy server -> upstream processes -> audit logger -> ctx.
	evaluator, err := policy.NewEvaluator(toPolicyConfig(cfg.Policy))
	if err != nil {
		t.Fatalf("policy.NewEvaluator() error: %v", err)
	}

	redactor, err := policy.NewRedactor(cfg.SecretValues(), toPolicyPatterns(cfg.Redaction.CustomPatterns))
	if err != nil {
		t.Fatalf("policy.NewRedactor() error: %v", err)
	}

	auditLogger, err := audit.NewLogger(cfg.Audit.Path, cfg.Audit.LogArgumentsEnabled(), redactor.Redact)
	if err != nil {
		t.Fatalf("audit.NewLogger() error: %v", err)
	}
	t.Cleanup(func() { _ = auditLogger.Close() })

	mgr, err := upstream.NewManager(specs)
	if err != nil {
		t.Fatalf("upstream.NewManager() error: %v", err)
	}
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("mgr.Start() error: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	clients, err := proxy.ConnectManager(ctx, mgr, nil)
	if err != nil {
		t.Fatalf("proxy.ConnectManager() error: %v", err)
	}

	p, err := proxy.New(ctx, proxy.Options{
		Upstreams: clients,
		Evaluator: policyEvaluatorAdapter{evaluator: evaluator},
		Redactor:  redactor,
		Audit:     auditLoggerAdapter{logger: auditLogger},
	})
	if err != nil {
		t.Fatalf("proxy.New() error: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	client, closeClient := connectInMemoryClient(ctx, t, p)

	// 1. Verify aggregated namespaced tool discovery across both servers.
	verifyToolDiscovery(ctx, t, client)

	// 2. Verify secret isolation (both host-to-child and cross-server) and exact secret delivery.
	verifySecretIsolation(ctx, t, client, alphaSecret, betaSecret)

	// 3. Verify policy call blocking (tool glob + argument regex + namespace scoping).
	verifyCallBlocking(ctx, t, client, alphaSecret)

	// 4. Verify response and wire error redaction across configured, built-in, and custom patterns.
	verifyResponseRedaction(ctx, t, client, alphaSecret, betaSecret, customSecret)

	// Shut down in strict dependency order before inspecting the JSONL audit log on disk.
	closeClient()
	if err := p.Close(); err != nil {
		t.Fatalf("p.Close() error: %v", err)
	}
	if err := mgr.Close(); err != nil {
		t.Fatalf("mgr.Close() error: %v", err)
	}
	if err := auditLogger.Close(); err != nil {
		t.Fatalf("auditLogger.Close() error: %v", err)
	}

	// 5. Verify JSONL audit log output on disk.
	verifyAuditLog(t, auditPath, []string{alphaSecret, betaSecret, hostOnlySecret, customSecret, "s3cr3tPass"})
}

func verifyToolDiscovery(ctx context.Context, t *testing.T, client *mcp.ClientSession) {
	t.Helper()

	res, err := client.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error: %v", err)
	}

	got := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		got = append(got, tool.Name)
	}
	slices.Sort(got)

	want := []string{
		"alpha__call_count",
		"alpha__delete_file",
		"alpha__fail_with_secret",
		"alpha__inspect_env",
		"alpha__leak_secrets",
		"alpha__run_query",
		"beta__call_count",
		"beta__delete_file",
		"beta__fail_with_secret",
		"beta__inspect_env",
		"beta__leak_secrets",
		"beta__run_query",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ListTools() = %v, want %v", got, want)
	}
}

func verifySecretIsolation(ctx context.Context, t *testing.T, client *mcp.ClientSession, alphaSecret, betaSecret string) {
	t.Helper()

	assertEnv := func(tool string, wantAlpha, wantBeta bool, wantAlphaHash, wantBetaHash, expectedSecretKey string) {
		t.Helper()
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: tool})
		if err != nil {
			t.Fatalf("CallTool(%s) error: %v", tool, err)
		}
		if res.IsError {
			t.Fatalf("CallTool(%s) returned error: %+v", tool, res)
		}
		var got struct {
			HasAlphaToken    bool     `json:"has_alpha_token"`
			HasBetaToken     bool     `json:"has_beta_token"`
			HasHostSecret    bool     `json:"has_host_secret"`
			AlphaTokenSHA256 string   `json:"alpha_token_sha256"`
			BetaTokenSHA256  string   `json:"beta_token_sha256"`
			EnvKeys          []string `json:"env_keys"`
		}
		raw := res.Content[0].(*mcp.TextContent).Text
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatalf("unmarshal %s response %q: %v", tool, raw, err)
		}
		if got.HasAlphaToken != wantAlpha || got.AlphaTokenSHA256 != wantAlphaHash {
			t.Fatalf("%s alpha token = (present:%v, sha256:%q), want (present:%v, sha256:%q)",
				tool, got.HasAlphaToken, got.AlphaTokenSHA256, wantAlpha, wantAlphaHash)
		}
		if got.HasBetaToken != wantBeta || got.BetaTokenSHA256 != wantBetaHash {
			t.Fatalf("%s beta token = (present:%v, sha256:%q), want (present:%v, sha256:%q)",
				tool, got.HasBetaToken, got.BetaTokenSHA256, wantBeta, wantBetaHash)
		}
		if got.HasHostSecret {
			t.Fatalf("%s leaked host-only secret VUZOL_HOST_ONLY_SECRET", tool)
		}
		if !slices.Contains(got.EnvKeys, expectedSecretKey) {
			t.Fatalf("%s env keys %v missing %q", tool, got.EnvKeys, expectedSecretKey)
		}
		for _, k := range got.EnvKeys {
			if k == expectedSecretKey {
				continue
			}
			if !slices.Contains(upstream.MinimalEnvVars, k) {
				t.Fatalf("%s leaked unexpected env var %q (all keys: %v)", tool, k, got.EnvKeys)
			}
		}
	}

	assertEnv("alpha__inspect_env", true, false, sha256Hex(alphaSecret), "", "ALPHA_TOKEN")
	assertEnv("beta__inspect_env", false, true, "", sha256Hex(betaSecret), "BETA_TOKEN")
}

func verifyCallBlocking(ctx context.Context, t *testing.T, client *mcp.ClientSession, alphaSecret string) {
	t.Helper()

	readCount := func(tool string) int {
		t.Helper()
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: tool})
		if err != nil {
			t.Fatalf("CallTool(%s) error: %v", tool, err)
		}
		n, err := strconv.Atoi(res.Content[0].(*mcp.TextContent).Text)
		if err != nil {
			t.Fatalf("parse %s result: %v", tool, err)
		}
		return n
	}

	beforeCount := readCount("alpha__call_count")

	delRes, err := client.CallTool(ctx, &mcp.CallToolParams{
		Name:      "alpha__delete_file",
		Arguments: map[string]any{"path": "/etc/passwd"},
	})
	if err != nil {
		t.Fatalf("CallTool(alpha__delete_file) transport error: %v", err)
	}
	if !delRes.IsError {
		t.Fatalf("expected alpha__delete_file to be blocked, got IsError=false: %+v", delRes)
	}
	delText := delRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(delText, "block-delete") {
		t.Fatalf("expected block-delete rule in error text, got %q", delText)
	}

	// Same tool name on beta must not be blocked by alpha__delete_*.
	betaDelRes, err := client.CallTool(ctx, &mcp.CallToolParams{
		Name:      "beta__delete_file",
		Arguments: map[string]any{"path": "/tmp/ok"},
	})
	if err != nil {
		t.Fatalf("CallTool(beta__delete_file) error: %v", err)
	}
	if betaDelRes.IsError || betaDelRes.Content[0].(*mcp.TextContent).Text != "deleted" {
		t.Fatalf("expected beta__delete_file to succeed, got %+v", betaDelRes)
	}

	dropRes, err := client.CallTool(ctx, &mcp.CallToolParams{
		Name:      "alpha__run_query",
		Arguments: map[string]any{"sql": "DROP TABLE users"},
	})
	if err != nil {
		t.Fatalf("CallTool(alpha__run_query DROP) transport error: %v", err)
	}
	if !dropRes.IsError {
		t.Fatalf("expected alpha__run_query DROP TABLE to be blocked, got IsError=false")
	}
	dropText := dropRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(dropText, "block-drop-table") {
		t.Fatalf("expected block-drop-table rule in error text, got %q", dropText)
	}

	// Allowed query passes through and reaches upstream; echoed secret is redacted.
	okRes, err := client.CallTool(ctx, &mcp.CallToolParams{
		Name:      "alpha__run_query",
		Arguments: map[string]any{"sql": "SELECT '" + alphaSecret + "'"},
	})
	if err != nil {
		t.Fatalf("CallTool(alpha__run_query SELECT) error: %v", err)
	}
	if okRes.IsError {
		t.Fatalf("expected SELECT query to be allowed, got error: %+v", okRes)
	}
	okText := okRes.Content[0].(*mcp.TextContent).Text
	if okText != "executed:SELECT '[REDACTED]'" {
		t.Fatalf("alpha__run_query text = %q, want %q", okText, "executed:SELECT '[REDACTED]'")
	}

	// Only the single allowed run_query call should have incremented alpha's counter.
	afterCount := readCount("alpha__call_count")
	if afterCount != beforeCount+1 {
		t.Fatalf("alpha upstream call_count delta = %d, want 1 (blocked calls must not reach upstream)", afterCount-beforeCount)
	}
}

func verifyResponseRedaction(ctx context.Context, t *testing.T, client *mcp.ClientSession, alphaSecret, betaSecret, customSecret string) {
	t.Helper()

	wantText := "token=[REDACTED] db=postgres://app:[REDACTED]@db.internal:5432/prod id=[REDACTED]"

	for _, tool := range []string{"alpha__leak_secrets", "beta__leak_secrets"} {
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: tool})
		if err != nil {
			t.Fatalf("CallTool(%s) error: %v", tool, err)
		}
		if res.IsError {
			t.Fatalf("CallTool(%s) returned error: %+v", tool, res)
		}

		text := res.Content[0].(*mcp.TextContent).Text
		if text != wantText {
			t.Fatalf("%s redacted text = %q, want %q", tool, text, wantText)
		}

		structured, ok := res.StructuredContent.(map[string]any)
		if !ok {
			t.Fatalf("%s expected StructuredContent map, got %T", tool, res.StructuredContent)
		}
		if structured["token"] != policy.Redacted || structured["id"] != policy.Redacted {
			t.Fatalf("%s unexpected redacted StructuredContent: %+v", tool, structured)
		}
	}

	// Verify wire-level JSON-RPC error from upstream is also redacted.
	_, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "alpha__fail_with_secret"})
	if err == nil {
		t.Fatalf("expected error from alpha__fail_with_secret")
	}
	for _, secret := range []string{alphaSecret, betaSecret, customSecret} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("alpha__fail_with_secret leaked %q in error: %v", secret, err)
		}
	}
	var wireErr *jsonrpc.Error
	if !errors.As(err, &wireErr) {
		t.Fatalf("expected *jsonrpc.Error from alpha__fail_with_secret, got %T: %v", err, err)
	}
	if !strings.Contains(wireErr.Message, policy.Redacted) {
		t.Fatalf("expected redacted wire error message, got %q", wireErr.Message)
	}
	if strings.Contains(string(wireErr.Data), customSecret) || !strings.Contains(string(wireErr.Data), policy.Redacted) {
		t.Fatalf("expected redacted wire error data, got %s", string(wireErr.Data))
	}
}

func verifyAuditLog(t *testing.T, auditPath string, forbiddenSecrets []string) {
	t.Helper()

	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("stat audit log: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("audit log permissions = %04o, want 0600", perm)
	}

	rawBytes, err := os.ReadFile(filepath.Clean(auditPath))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	rawLog := string(rawBytes)
	for _, secret := range forbiddenSecrets {
		if strings.Contains(rawLog, secret) {
			t.Fatalf("audit log leaked raw secret %q", secret)
		}
	}

	var records []auditRecord
	scanner := bufio.NewScanner(strings.NewReader(rawLog))
	for scanner.Scan() {
		line := scanner.Text()
		var rec auditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", line, err)
		}
		if _, err := time.Parse(time.RFC3339Nano, rec.Timestamp); err != nil {
			t.Fatalf("invalid RFC3339 timestamp %q: %v", rec.Timestamp, err)
		}
		if rec.DurationMs < 0 {
			t.Fatalf("negative duration_ms in record: %+v", rec)
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}

	type wantRecord struct {
		server     string
		tool       string
		decision   string
		rule       string
		redactions int
		wantErr    bool
		wantSQLArg string
	}

	want := []wantRecord{
		{server: "alpha", tool: "alpha__inspect_env", decision: proxy.DecisionAllow},
		{server: "beta", tool: "beta__inspect_env", decision: proxy.DecisionAllow},
		{server: "alpha", tool: "alpha__call_count", decision: proxy.DecisionAllow},
		{server: "alpha", tool: "alpha__delete_file", decision: proxy.DecisionDeny, rule: "block-delete", wantErr: true},
		{server: "beta", tool: "beta__delete_file", decision: proxy.DecisionAllow},
		{server: "alpha", tool: "alpha__run_query", decision: proxy.DecisionDeny, rule: "block-drop-table", wantErr: true},
		{server: "alpha", tool: "alpha__run_query", decision: proxy.DecisionAllow, redactions: 1, wantSQLArg: "SELECT '[REDACTED]'"},
		{server: "alpha", tool: "alpha__call_count", decision: proxy.DecisionAllow},
		{server: "alpha", tool: "alpha__leak_secrets", decision: proxy.DecisionAllow, redactions: 5},
		{server: "beta", tool: "beta__leak_secrets", decision: proxy.DecisionAllow, redactions: 5},
		{server: "alpha", tool: "alpha__fail_with_secret", decision: proxy.DecisionAllow, redactions: 2, wantErr: true},
	}

	if len(records) != len(want) {
		t.Fatalf("got %d audit records, want %d:\n%s", len(records), len(want), rawLog)
	}

	for i, w := range want {
		got := records[i]
		if got.Server != w.server || got.Tool != w.tool || got.Decision != w.decision ||
			got.Rule != w.rule || got.Redactions != w.redactions || (got.Error != "") != w.wantErr {
			t.Fatalf("record[%d] = %+v, want %+v", i, got, w)
		}
		if w.wantSQLArg != "" {
			if sqlArg, _ := got.Arguments["sql"].(string); sqlArg != w.wantSQLArg {
				t.Fatalf("record[%d].Arguments[sql] = %q, want %q", i, sqlArg, w.wantSQLArg)
			}
		}
	}
}

type policyEvaluatorAdapter struct {
	evaluator *policy.Evaluator
}

func (e policyEvaluatorAdapter) Evaluate(tool string, args map[string]any) proxy.Decision {
	d := e.evaluator.Evaluate(tool, args)
	return proxy.Decision{
		Allowed: d.Allowed,
		Rule:    d.Rule,
		Reason:  d.Reason,
	}
}

type auditLoggerAdapter struct {
	logger *audit.Logger
}

func (a auditLoggerAdapter) Log(ev proxy.AuditEvent) error {
	return a.logger.Log(audit.Event{
		Timestamp:  ev.Timestamp,
		Server:     ev.Server,
		Tool:       ev.Tool,
		Arguments:  ev.Arguments,
		Decision:   ev.Decision,
		Rule:       ev.Rule,
		Reason:     ev.Reason,
		Redactions: ev.Redactions,
		Duration:   ev.Duration,
		Error:      ev.Error,
	})
}

func toPolicyConfig(c config.PolicyConfig) policy.EvaluatorConfig {
	allow := make([]policy.Rule, len(c.Allow))
	for i, r := range c.Allow {
		allow[i] = policy.Rule{
			Name:      r.Name,
			Tool:      r.Tool,
			ArgsRegex: r.ArgsRegex,
		}
	}
	deny := make([]policy.Rule, len(c.Deny))
	for i, r := range c.Deny {
		deny[i] = policy.Rule{
			Name:      r.Name,
			Tool:      r.Tool,
			ArgsRegex: r.ArgsRegex,
		}
	}
	return policy.EvaluatorConfig{
		DefaultAction: c.DefaultAction,
		Allow:         allow,
		Deny:          deny,
	}
}

func toPolicyPatterns(in []config.PatternConfig) []policy.Pattern {
	out := make([]policy.Pattern, len(in))
	for i, p := range in {
		out[i] = policy.Pattern{
			Name:  p.Name,
			Regex: p.Regex,
		}
	}
	return out
}

func connectInMemoryClient(ctx context.Context, t *testing.T, p *proxy.Proxy) (*mcp.ClientSession, func()) {
	t.Helper()

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- p.Run(ctx, serverTransport)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect() error: %v", err)
	}

	var closeOnce sync.Once
	closeFn := func() {
		closeOnce.Do(func() {
			if err := session.Close(); err != nil {
				t.Errorf("session.Close() error: %v", err)
			}
			select {
			case err := <-serverErr:
				if err != nil && ctx.Err() == nil {
					t.Errorf("proxy server exited with error: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Errorf("proxy server did not shut down in time")
			}
		})
	}
	t.Cleanup(closeFn)

	return session, closeFn
}

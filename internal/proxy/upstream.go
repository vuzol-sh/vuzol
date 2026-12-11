package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/vuzol-sh/vuzol/internal/upstream"
)

// MCPUpstream adapts an official MCP SDK ClientSession to UpstreamClient.
type MCPUpstream struct {
	name      string
	session   *mcp.ClientSession
	closeOnce sync.Once
	closeErr  error
}

// ConnectUpstream opens an MCP client session over transport for the named
// upstream server.
func ConnectUpstream(ctx context.Context, name string, transport mcp.Transport, impl *mcp.Implementation) (*MCPUpstream, error) {
	if err := ValidateServerName(name); err != nil {
		return nil, err
	}
	if transport == nil {
		return nil, fmt.Errorf("upstream %q: transport is required", name)
	}
	if impl == nil {
		impl = defaultImplementation()
	}

	client := mcp.NewClient(impl, &mcp.ClientOptions{
		Logger:       slog.New(slog.DiscardHandler),
		Capabilities: &mcp.ClientCapabilities{},
	})

	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("upstream %q: connect: %w", name, err)
	}

	return &MCPUpstream{
		name:    name,
		session: session,
	}, nil
}

// ListTools fetches all tools exposed by the upstream server across pages.
func (u *MCPUpstream) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	for tool, err := range u.session.Tools(ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("upstream %q: list tools: %w", u.name, err)
		}
		tools = append(tools, tool)
	}
	return tools, nil
}

// CallTool invokes a tool on the upstream server.
func (u *MCPUpstream) CallTool(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	return u.session.CallTool(ctx, params)
}

// Close closes the underlying MCP client session. It is safe to call multiple
// times.
func (u *MCPUpstream) Close() error {
	u.closeOnce.Do(func() {
		u.closeErr = u.session.Close()
	})
	return u.closeErr
}

// ConnectManager connects MCP client sessions to every started process managed
// by mgr concurrently. If any connection fails, all established sessions are
// closed before returning the error.
func ConnectManager(ctx context.Context, mgr *upstream.Manager, impl *mcp.Implementation) (map[string]UpstreamClient, error) {
	if mgr == nil {
		return nil, errors.New("upstream manager is required")
	}
	if impl == nil {
		impl = defaultImplementation()
	}

	names := mgr.Names()
	if len(names) == 0 {
		return map[string]UpstreamClient{}, nil
	}

	connectCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		name   string
		client *MCPUpstream
		err    error
	}

	results := make(chan result, len(names))
	var wg sync.WaitGroup

	for _, name := range names {
		proc, ok := mgr.Get(name)
		if !ok {
			continue
		}

		wg.Add(1)
		go func(serverName string, p *upstream.Process) {
			defer wg.Done()

			stdout := p.Stdout()
			stdin := p.Stdin()
			if stdout == nil || stdin == nil {
				cancel()
				results <- result{
					name: serverName,
					err:  fmt.Errorf("upstream %q: process is not started", serverName),
				}
				return
			}

			transport := &mcp.IOTransport{
				Reader: stdout,
				Writer: stdin,
			}
			client, err := ConnectUpstream(connectCtx, serverName, transport, impl)
			if err != nil {
				cancel()
				results <- result{name: serverName, err: err}
				return
			}
			results <- result{name: serverName, client: client}
		}(name, proc)
	}

	wg.Wait()
	close(results)

	clients := make(map[string]UpstreamClient, len(names))
	var errs []error
	for res := range results {
		if res.err != nil {
			errs = append(errs, res.err)
			continue
		}
		clients[res.name] = res.client
	}

	if len(errs) > 0 {
		for _, c := range clients {
			_ = c.Close()
		}
		return nil, errors.Join(errs...)
	}

	return clients, nil
}

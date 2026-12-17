package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/vuzol-sh/vuzol/internal/audit"
	"github.com/vuzol-sh/vuzol/internal/config"
	"github.com/vuzol-sh/vuzol/internal/proxy"
	"github.com/vuzol-sh/vuzol/internal/upstream"
)

// serve loads the config, starts every upstream server and runs the proxy
// over stdio until ctx is canceled or the AI client disconnects. Nothing is
// written to stdout here: it belongs to the MCP protocol.
func serve(ctx context.Context, path string, stderr io.Writer) (err error) {
	cfg, err := config.Load(path)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	evaluator, redactor, err := buildPolicy(cfg)
	if err != nil {
		return err
	}

	logger, err := audit.NewLogger(cfg.Audit.Path, cfg.Audit.LogArgumentsEnabled(), redactor.Redact)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer func() {
		if closeErr := logger.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close audit log: %w", closeErr))
		}
	}()

	mgr, err := upstream.NewManager(serverSpecs(cfg.Servers, stderr))
	if err != nil {
		return fmt.Errorf("configure upstreams: %w", err)
	}
	if err := mgr.Start(ctx); err != nil {
		return fmt.Errorf("start upstreams: %w", err)
	}
	defer func() {
		if closeErr := mgr.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("stop upstreams: %w", closeErr))
		}
	}()

	clients, err := proxy.ConnectManager(ctx, mgr, implementation())
	if err != nil {
		return fmt.Errorf("connect upstreams: %w", err)
	}

	p, err := proxy.New(ctx, proxy.Options{
		Implementation: implementation(),
		Upstreams:      clients,
		Evaluator:      evaluatorAdapter{evaluator: evaluator},
		Redactor:       redactor,
		Audit:          auditAdapter{logger: logger},
		ErrWriter:      stderr,
	})
	if err != nil {
		return errors.Join(fmt.Errorf("start proxy: %w", err), closeClients(clients))
	}
	defer func() {
		if closeErr := p.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close proxy: %w", closeErr))
		}
	}()

	// nil transport = stdio. Ctrl+C / SIGTERM cancels ctx: that is a normal
	// shutdown, not an error.
	if err := p.Run(ctx, nil); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

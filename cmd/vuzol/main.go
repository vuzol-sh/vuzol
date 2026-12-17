// Command vuzol runs the local MCP security proxy.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/vuzol-sh/vuzol/internal/cli"
)

func main() {
	// Ctrl+C or SIGTERM (the AI client closing vuzol) cancels ctx, and serve
	// shuts down every upstream process cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)

	// os.Exit skips deferred calls, so stop is called explicitly.
	stop()
	os.Exit(code)
}

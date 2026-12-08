package upstream_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vuzol-sh/vuzol/internal/upstream"
)

// TestHelperProcess is invoked as a subprocess by tests in this package.
func TestHelperProcess(_ *testing.T) {
	mode := os.Getenv("VUZOL_TEST_HELPER_MODE")
	if mode == "" {
		return
	}

	switch mode {
	case "dump-env":
		for _, kv := range os.Environ() {
			fmt.Println(kv)
		}
		os.Exit(0)

	case "wait-signal":
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		fmt.Println("ready")
		<-sigCh
		os.Exit(0)

	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode: %s\n", mode)
		os.Exit(2)
	}
}

func helperSpec(name, mode string, secrets map[string]string) upstream.ServerSpec {
	merged := make(map[string]string, len(secrets)+1)
	for k, v := range secrets {
		merged[k] = v
	}
	merged["VUZOL_TEST_HELPER_MODE"] = mode

	return upstream.ServerSpec{
		Name:    name,
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperProcess$"},
		Secrets: merged,
	}
}

func TestBuildEnvIsolation(t *testing.T) {
	t.Setenv("VUZOL_HOST_LEAK", "must-not-appear")

	env := upstream.BuildEnv(map[string]string{
		"GITHUB_TOKEN": "gh-secret",
	})

	envMap := parseEnv(env)
	if _, leaked := envMap["VUZOL_HOST_LEAK"]; leaked {
		t.Fatalf("host secret leaked into stripped env")
	}
	if got := envMap["GITHUB_TOKEN"]; got != "gh-secret" {
		t.Fatalf("GITHUB_TOKEN = %q, want %q", got, "gh-secret")
	}
	if _, hasPath := envMap["PATH"]; !hasPath {
		t.Fatalf("expected PATH to be preserved in minimal env")
	}
}

func TestManagerSecretIsolationBetweenServers(t *testing.T) {
	t.Setenv("VUZOL_HOST_SECRET", "host-only-secret")

	mgr, err := upstream.NewManager([]upstream.ServerSpec{
		helperSpec("alpha", "dump-env", map[string]string{"ALPHA_TOKEN": "alpha-val"}),
		helperSpec("beta", "dump-env", map[string]string{"BETA_TOKEN": "beta-val"}),
	})
	if err != nil {
		t.Fatalf("NewManager() unexpected error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start() unexpected error: %v", err)
	}
	defer func() {
		_ = mgr.Close()
	}()

	alphaEnv := readChildEnv(t, mgr, "alpha")
	betaEnv := readChildEnv(t, mgr, "beta")

	if alphaEnv["ALPHA_TOKEN"] != "alpha-val" {
		t.Fatalf("alpha missing its own secret: got %q", alphaEnv["ALPHA_TOKEN"])
	}
	if _, leaked := alphaEnv["BETA_TOKEN"]; leaked {
		t.Fatalf("alpha saw beta's secret")
	}
	if _, leaked := alphaEnv["VUZOL_HOST_SECRET"]; leaked {
		t.Fatalf("alpha saw host secret")
	}

	if betaEnv["BETA_TOKEN"] != "beta-val" {
		t.Fatalf("beta missing its own secret: got %q", betaEnv["BETA_TOKEN"])
	}
	if _, leaked := betaEnv["ALPHA_TOKEN"]; leaked {
		t.Fatalf("beta saw alpha's secret")
	}
	if _, leaked := betaEnv["VUZOL_HOST_SECRET"]; leaked {
		t.Fatalf("beta saw host secret")
	}
}

func TestGracefulShutdownOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	proc := upstream.NewProcess(helperSpec("worker", "wait-signal", nil))
	if err := proc.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start() unexpected error: %v", err)
	}

	waitForReadyLine(t, proc)

	cancel()

	done := make(chan error, 1)
	go func() {
		done <- proc.Wait()
	}()

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("expected clean exit on SIGTERM, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		_ = proc.Close()
		t.Fatalf("process did not shut down after context cancellation")
	}
}

func TestManagerCloseGracefulShutdown(t *testing.T) {
	mgr, err := upstream.NewManager([]upstream.ServerSpec{
		helperSpec("one", "wait-signal", nil),
		helperSpec("two", "wait-signal", nil),
	})
	if err != nil {
		t.Fatalf("NewManager() unexpected error: %v", err)
	}

	if err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start() unexpected error: %v", err)
	}

	p1, _ := mgr.Get("one")
	p2, _ := mgr.Get("two")
	waitForReadyLine(t, p1)
	waitForReadyLine(t, p2)

	if err := mgr.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}
	if err := mgr.Close(); err != nil {
		t.Fatalf("second Close() should be idempotent, got: %v", err)
	}
}

func TestManagerStartRollsBackOnFailure(t *testing.T) {
	mgr, err := upstream.NewManager([]upstream.ServerSpec{
		helperSpec("a-good", "wait-signal", nil),
		{
			Name:    "b-bad",
			Command: "/nonexistent/vuzol-binary-does-not-exist",
		},
	})
	if err != nil {
		t.Fatalf("NewManager() unexpected error: %v", err)
	}

	err = mgr.Start(context.Background())
	if err == nil {
		_ = mgr.Close()
		t.Fatalf("expected Start() to fail for nonexistent binary")
	}

	good, _ := mgr.Get("a-good")
	done := make(chan struct{})
	go func() {
		_ = good.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("already-started process was not cleaned up after sibling startup failure")
	}
}

func TestNewManagerValidation(t *testing.T) {
	tests := []struct {
		name  string
		specs []upstream.ServerSpec
	}{
		{
			name:  "empty server name",
			specs: []upstream.ServerSpec{{Name: "", Command: "echo"}},
		},
		{
			name:  "missing command",
			specs: []upstream.ServerSpec{{Name: "github", Command: ""}},
		},
		{
			name: "duplicate server name",
			specs: []upstream.ServerSpec{
				{Name: "github", Command: "echo"},
				{Name: "github", Command: "echo"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := upstream.NewManager(tc.specs); err == nil {
				t.Fatalf("expected validation error, got nil")
			}
		})
	}
}

func readChildEnv(t *testing.T, mgr *upstream.Manager, name string) map[string]string {
	t.Helper()
	proc, ok := mgr.Get(name)
	if !ok {
		t.Fatalf("server %q not found", name)
	}

	var lines []string
	scanner := bufio.NewScanner(proc.Stdout())
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read stdout for %q: %v", name, err)
	}
	if err := proc.Wait(); err != nil {
		t.Fatalf("wait for %q: %v", name, err)
	}
	return parseEnv(lines)
}

func waitForReadyLine(t *testing.T, proc *upstream.Process) {
	t.Helper()
	scanner := bufio.NewScanner(proc.Stdout())
	if !scanner.Scan() || scanner.Text() != "ready" {
		t.Fatalf("expected helper %q to emit ready line, got %q (err=%v)", proc.Name(), scanner.Text(), scanner.Err())
	}
}

func parseEnv(lines []string) map[string]string {
	out := make(map[string]string, len(lines))
	for _, line := range lines {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

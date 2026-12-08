package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const defaultShutdownTimeout = 5 * time.Second

// ServerSpec describes an upstream stdio MCP server process.
type ServerSpec struct {
	Name    string
	Command string
	Args    []string
	Secrets map[string]string
	Stderr  io.Writer
}

// BuildCommand creates an exec.Cmd with a stripped environment and graceful
// SIGTERM-then-SIGKILL cancellation behavior.
func BuildCommand(ctx context.Context, spec ServerSpec) (*exec.Cmd, error) {
	if strings.TrimSpace(spec.Command) == "" {
		return nil, fmt.Errorf("upstream %q: command is required", spec.Name)
	}

	//nolint:gosec // Command and args are explicitly configured by the user.
	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Env = BuildEnv(spec.Secrets)
	if spec.Stderr != nil {
		cmd.Stderr = spec.Stderr
	} else {
		cmd.Stderr = io.Discard
	}

	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.WaitDelay = defaultShutdownTimeout

	return cmd, nil
}

// Process manages the lifecycle of a single isolated stdio child process.
type Process struct {
	spec            ServerSpec
	shutdownTimeout time.Duration

	mu      sync.Mutex
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	done    chan struct{}
	waitErr error
	started bool
	closed  bool
}

// NewProcess creates a Process for the given ServerSpec without starting it.
func NewProcess(spec ServerSpec) *Process {
	return &Process{
		spec:            spec,
		shutdownTimeout: defaultShutdownTimeout,
	}
}

// Start launches the child process with an isolated environment and stdio pipes.
func (p *Process) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.started {
		return fmt.Errorf("upstream %q: already started", p.spec.Name)
	}

	cmd, err := BuildCommand(ctx, p.spec)
	if err != nil {
		return err
	}

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("upstream %q: stdin pipe: %w", p.spec.Name, err)
	}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return fmt.Errorf("upstream %q: stdout pipe: %w", p.spec.Name, err)
	}

	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW

	if err := cmd.Start(); err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return fmt.Errorf("upstream %q: start %q: %w", p.spec.Name, p.spec.Command, err)
	}

	// Close the child's ends in the parent so EOF propagates cleanly on exit.
	_ = stdinR.Close()
	_ = stdoutW.Close()

	done := make(chan struct{})
	p.cmd = cmd
	p.stdin = stdinW
	p.stdout = stdoutR
	p.done = done
	p.started = true

	go func() {
		err := cmd.Wait()
		p.mu.Lock()
		p.waitErr = err
		p.mu.Unlock()
		close(done)
	}()

	return nil
}

// Name returns the server name.
func (p *Process) Name() string {
	return p.spec.Name
}

// Stdin returns the write end of the child process standard input.
func (p *Process) Stdin() io.WriteCloser {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stdin
}

// Stdout returns the read end of the child process standard output.
func (p *Process) Stdout() io.ReadCloser {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stdout
}

// Wait blocks until the child process exits and returns its exit error.
func (p *Process) Wait() error {
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	if done == nil {
		return nil
	}
	<-done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}

// Close gracefully shuts down the child process (close stdin -> SIGTERM -> SIGKILL).
func (p *Process) Close() error {
	p.mu.Lock()
	if !p.started || p.closed {
		p.closed = true
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	cmd := p.cmd
	stdin := p.stdin
	stdout := p.stdout
	done := p.done
	timeout := p.shutdownTimeout
	p.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}

	if cmd != nil && cmd.Process != nil {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
			_ = cmd.Process.Kill()
		}
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
	}

	if stdout != nil {
		_ = stdout.Close()
	}

	p.mu.Lock()
	err := p.waitErr
	p.mu.Unlock()

	if isExpectedShutdownErr(err) {
		return nil
	}
	return err
}

func isExpectedShutdownErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return true
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		return false
	}
	sig := status.Signal()
	return sig == syscall.SIGTERM || sig == syscall.SIGKILL
}

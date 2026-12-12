package audit_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vuzol-sh/vuzol/internal/audit"
)

// maskSecret stands in for policy.Redactor so these tests depend on audit only.
func maskSecret(s string) (string, int) {
	n := strings.Count(s, "s3cr3t")
	return strings.ReplaceAll(s, "s3cr3t", "[REDACTED]"), n
}

func TestLogWritesMaskedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.NewLogger(path, true, maskSecret)
	if err != nil {
		t.Fatalf("NewLogger() unexpected error: %v", err)
	}

	args := map[string]any{
		"sql":  "SELECT 's3cr3t'",
		"opts": map[string]any{"tags": []any{"ok", "s3cr3t"}},
		"n":    json.Number("7"),
	}
	err = l.Log(audit.Event{
		Timestamp:  time.Date(2026, 12, 12, 10, 0, 0, 0, time.FixedZone("MSK", 3*60*60)),
		Server:     "postgres",
		Tool:       "postgres__query",
		Arguments:  args,
		Decision:   "allow",
		Rule:       "read-only",
		Reason:     "matched allow rule",
		Redactions: 2,
		Duration:   1500 * time.Millisecond,
		Error:      "upstream said s3cr3t",
	})
	if err != nil {
		t.Fatalf("Log() unexpected error: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}

	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	if strings.Contains(lines[0], "s3cr3t") {
		t.Fatalf("secret leaked into audit log: %s", lines[0])
	}

	var got map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("line is not valid JSON: %v", err)
	}
	want := map[string]any{
		"ts":          "2026-12-12T07:00:00Z",
		"server":      "postgres",
		"tool":        "postgres__query",
		"decision":    "allow",
		"rule":        "read-only",
		"reason":      "matched allow rule",
		"redactions":  float64(2),
		"duration_ms": float64(1500),
		"error":       "upstream said [REDACTED]",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}

	gotArgs, _ := got["arguments"].(map[string]any)
	if gotArgs["sql"] != "SELECT '[REDACTED]'" {
		t.Errorf("arguments.sql = %v", gotArgs["sql"])
	}
	tags := gotArgs["opts"].(map[string]any)["tags"].([]any)
	if tags[1] != "[REDACTED]" {
		t.Errorf("nested argument not masked: %v", tags)
	}

	// The caller's map must not be modified by masking.
	if args["sql"] != "SELECT 's3cr3t'" {
		t.Errorf("Log() mutated caller arguments: %v", args["sql"])
	}
}

func TestLogOmitsArgumentsWhenDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.NewLogger(path, false, maskSecret)
	if err != nil {
		t.Fatalf("NewLogger() unexpected error: %v", err)
	}
	if err := l.Log(audit.Event{Tool: "github__get_repo", Decision: "allow", Arguments: map[string]any{"repo": "x"}}); err != nil {
		t.Fatalf("Log() unexpected error: %v", err)
	}
	_ = l.Close()

	line := readLines(t, path)[0]
	if strings.Contains(line, `"arguments"`) {
		t.Fatalf("arguments written with logArguments=false: %s", line)
	}
}

func TestNewLoggerCreatesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "state", "audit.jsonl")
	l, err := audit.NewLogger(path, true, maskSecret)
	if err != nil {
		t.Fatalf("NewLogger() unexpected error: %v", err)
	}
	defer func() { _ = l.Close() }()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("audit file not created: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("audit file permissions = %04o, want 0600", perm)
	}
}

func TestLogAppendsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := range 2 {
		l, err := audit.NewLogger(path, true, maskSecret)
		if err != nil {
			t.Fatalf("NewLogger() #%d unexpected error: %v", i, err)
		}
		if err := l.Log(audit.Event{Tool: "t", Decision: "allow"}); err != nil {
			t.Fatalf("Log() unexpected error: %v", err)
		}
		_ = l.Close()
	}
	if n := len(readLines(t, path)); n != 2 {
		t.Fatalf("got %d lines after reopen, want 2", n)
	}
}

func TestLogConcurrentLinesStayWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.NewLogger(path, true, maskSecret)
	if err != nil {
		t.Fatalf("NewLogger() unexpected error: %v", err)
	}

	const goroutines, perGoroutine = 50, 40
	payload := strings.Repeat("x", 2048) // long lines make interleaving likely if unsynchronized
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range perGoroutine {
				err := l.Log(audit.Event{
					Tool:      "load__test",
					Decision:  "allow",
					Arguments: map[string]any{"g": json.Number(string(rune('0' + g%10))), "i": i, "payload": payload},
				})
				if err != nil {
					t.Errorf("Log() unexpected error: %v", err)
				}
			}
		})
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}

	lines := readLines(t, path)
	if len(lines) != goroutines*perGoroutine {
		t.Fatalf("got %d lines, want %d", len(lines), goroutines*perGoroutine)
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatalf("line %d is corrupted: %.80s...", i, line)
		}
	}
}

func TestLogAfterClose(t *testing.T) {
	l, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), true, maskSecret)
	if err != nil {
		t.Fatalf("NewLogger() unexpected error: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close() should be a no-op, got: %v", err)
	}
	if err := l.Log(audit.Event{Tool: "t"}); !errors.Is(err, audit.ErrClosed) {
		t.Fatalf("Log() after Close = %v, want ErrClosed", err)
	}
}

func TestNewLoggerErrors(t *testing.T) {
	if _, err := audit.NewLogger("", true, maskSecret); err == nil {
		t.Fatalf("expected error for empty path")
	}
	if _, err := audit.NewLogger(filepath.Join(t.TempDir(), "a.jsonl"), true, nil); err == nil {
		t.Fatalf("expected error for nil redact function")
	}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatalf("open %q: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	return lines
}

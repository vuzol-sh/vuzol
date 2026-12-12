// Package audit writes one JSON line per handled tool call, masking secrets
// before anything reaches disk.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ErrClosed is returned by Log after Close.
var ErrClosed = errors.New("audit logger is closed")

// Event describes a single tool call. Its fields mirror proxy.AuditEvent so the
// two convert directly.
type Event struct {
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

// record is the on-disk shape of an Event.
type record struct {
	Timestamp  time.Time      `json:"ts"`
	Server     string         `json:"server"`
	Tool       string         `json:"tool"`
	Decision   string         `json:"decision"`
	Rule       string         `json:"rule,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	Arguments  map[string]any `json:"arguments,omitempty"`
	Redactions int            `json:"redactions"`
	DurationMs int64          `json:"duration_ms"`
	Error      string         `json:"error,omitempty"`
}

// Logger appends events to a JSONL file. It is safe for concurrent use.
type Logger struct {
	logArguments bool
	redact       func(string) (string, int)

	mu     sync.Mutex // guards file and closed
	file   *os.File
	closed bool
}

// NewLogger opens path for appending, creating it and its parent directories
// with owner-only permissions. Every string in arguments and errors passes
// through redact before it is written; arguments are omitted entirely unless
// logArguments is set.
func NewLogger(path string, logArguments bool, redact func(string) (string, int)) (*Logger, error) {
	if path == "" {
		return nil, errors.New("audit log path is required")
	}
	if redact == nil {
		return nil, errors.New("audit redact function is required")
	}

	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", path, err)
	}

	return &Logger{
		logArguments: logArguments,
		redact:       redact,
		file:         f,
	}, nil
}

// Log masks ev and appends it to the file as a single line.
func (l *Logger) Log(ev Event) error {
	// Encoding happens outside the lock so concurrent callers only queue for
	// the write itself.
	line, err := json.Marshal(l.toRecord(ev))
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	// One Write per line: with O_APPEND each line lands whole, never
	// interleaved with another.
	if _, err := l.file.Write(line); err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}

// Close flushes and closes the file. Later calls to Log return ErrClosed;
// calling Close again is a no-op.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.file.Close()
}

func (l *Logger) toRecord(ev Event) record {
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	rec := record{
		Timestamp:  ts.UTC(),
		Server:     ev.Server,
		Tool:       ev.Tool,
		Decision:   ev.Decision,
		Rule:       ev.Rule,
		Reason:     ev.Reason,
		Redactions: ev.Redactions,
		DurationMs: ev.Duration.Milliseconds(),
	}
	if ev.Error != "" {
		rec.Error, _ = l.redact(ev.Error)
	}
	if l.logArguments && len(ev.Arguments) > 0 {
		masked, _ := l.redactValue(ev.Arguments).(map[string]any)
		rec.Arguments = masked
	}
	return rec
}

// redactValue returns a copy of v with every string masked. It never modifies
// v, which the caller still owns.
func (l *Logger) redactValue(v any) any {
	switch val := v.(type) {
	case string:
		out, _ := l.redact(val)
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			out[k] = l.redactValue(elem)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = l.redactValue(elem)
		}
		return out
	case nil, bool, json.Number, float64, int, int64:
		return val
	default:
		// Unknown types are flattened to text so nothing escapes masking.
		out, _ := l.redact(fmt.Sprint(val))
		return out
	}
}

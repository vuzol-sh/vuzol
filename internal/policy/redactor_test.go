package policy_test

import (
	"strings"
	"sync"
	"testing"

	"github.com/vuzol-sh/vuzol/internal/policy"
)

func TestRedact(t *testing.T) {
	tests := []struct {
		name      string
		secrets   []string
		patterns  []policy.Pattern
		input     string
		want      string
		wantCount int
	}{
		{
			name:  "clean text is untouched",
			input: "Issue #42 created in vuzol-sh/vuzol",
			want:  "Issue #42 created in vuzol-sh/vuzol",
		},
		{
			name:      "exact loaded secret",
			secrets:   []string{"pg-secret-value"},
			input:     "connected with pg-secret-value ok",
			want:      "connected with [REDACTED] ok",
			wantCount: 1,
		},
		{
			name:      "exact secret repeated",
			secrets:   []string{"s3cr3t"},
			input:     "s3cr3t and again s3cr3t",
			want:      "[REDACTED] and again [REDACTED]",
			wantCount: 2,
		},
		{
			name:      "exact secret with regex metacharacters",
			secrets:   []string{"a.b*c"},
			input:     "value a.b*c but not aXbbbc",
			want:      "value [REDACTED] but not aXbbbc",
			wantCount: 1,
		},
		{
			name:      "longer secret wins over its prefix",
			secrets:   []string{"abc", "abcdef"},
			input:     "token=abcdef",
			want:      "token=[REDACTED]",
			wantCount: 1,
		},
		{
			name:    "empty secret is ignored",
			secrets: []string{""},
			input:   "nothing to hide",
			want:    "nothing to hide",
		},
		{
			name:      "github classic token",
			input:     "GITHUB_TOKEN=ghp_" + strings.Repeat("a", 36),
			want:      "GITHUB_TOKEN=[REDACTED]",
			wantCount: 1,
		},
		{
			name:      "github fine-grained token",
			input:     "github_pat_" + strings.Repeat("B", 30),
			want:      "[REDACTED]",
			wantCount: 1,
		},
		{
			name:      "aws access key id",
			input:     "key AKIA" + "IOSFODNN7EXAMPLE used", // split so gosec G101 ignores the fake key
			want:      "key [REDACTED] used",
			wantCount: 1,
		},
		{
			name:      "openai key",
			input:     "OPENAI_API_KEY=sk-proj-" + strings.Repeat("x", 40),
			want:      "OPENAI_API_KEY=[REDACTED]",
			wantCount: 1,
		},
		{
			name:      "private key block spanning lines",
			input:     "key:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\nAAAA\n-----END OPENSSH PRIVATE KEY-----\ndone",
			want:      "key:\n[REDACTED]\ndone",
			wantCount: 1,
		},
		{
			name:      "url password keeps user and host",
			input:     "dsn=postgres://app:" + "hunter2@db.internal:5432/prod", // split for gosec G101
			want:      "dsn=postgres://app:[REDACTED]@db.internal:5432/prod",
			wantCount: 1,
		},
		{
			name:  "url without password is untouched",
			input: "see https://example.com/docs and postgres://db:5432/prod",
			want:  "see https://example.com/docs and postgres://db:5432/prod",
		},
		{
			name:      "custom pattern",
			patterns:  []policy.Pattern{{Name: "internal-token", Regex: `vzl_[a-zA-Z0-9]{16}`}},
			input:     "internal vzl_ABCDEFGHIJKLMNOP here",
			want:      "internal [REDACTED] here",
			wantCount: 1,
		},
		{
			name:      "all layers in one text",
			secrets:   []string{"loaded-secret"},
			patterns:  []policy.Pattern{{Name: "internal-token", Regex: `vzl_[a-z]{8}`}},
			input:     "loaded-secret ghp_" + strings.Repeat("z", 36) + " vzl_abcdefgh",
			want:      "[REDACTED] [REDACTED] [REDACTED]",
			wantCount: 3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := policy.NewRedactor(tc.secrets, tc.patterns)
			if err != nil {
				t.Fatalf("NewRedactor() unexpected error: %v", err)
			}

			got, count := r.Redact(tc.input)
			if got != tc.want {
				t.Fatalf("Redact() output\n got: %q\nwant: %q", got, tc.want)
			}
			if count != tc.wantCount {
				t.Fatalf("Redact() count = %d, want %d", count, tc.wantCount)
			}
		})
	}
}

func TestNewRedactorErrors(t *testing.T) {
	tests := []struct {
		name     string
		patterns []policy.Pattern
		wantErr  string
	}{
		{
			name:     "missing name",
			patterns: []policy.Pattern{{Regex: `abc`}},
			wantErr:  "name is required",
		},
		{
			name:     "invalid regex",
			patterns: []policy.Pattern{{Name: "bad", Regex: `[unclosed`}},
			wantErr:  "invalid regex",
		},
		{
			name:     "regex matching empty string",
			patterns: []policy.Pattern{{Name: "greedy", Regex: `a*`}},
			wantErr:  "must not match the empty string",
		},
		{
			name:     "empty regex",
			patterns: []policy.Pattern{{Name: "empty", Regex: ``}},
			wantErr:  "must not match the empty string",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.NewRedactor(nil, tc.patterns)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestRedactConcurrent(t *testing.T) {
	r, err := policy.NewRedactor([]string{"shared-secret"}, nil)
	if err != nil {
		t.Fatalf("NewRedactor() unexpected error: %v", err)
	}

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			got, count := r.Redact("use shared-secret now")
			if got != "use [REDACTED] now" || count != 1 {
				t.Errorf("Redact() = %q, %d", got, count)
			}
		})
	}
	wg.Wait()
}

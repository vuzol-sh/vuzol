package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Redacted replaces every secret found in text.
const Redacted = "[REDACTED]"

// Pattern is a named regular expression whose matches are masked.
type Pattern struct {
	Name  string
	Regex string
}

// builtinPatterns catch well-known credential formats even when the secret was
// never loaded from config. Group is the capture group to mask; 0 masks the
// whole match.
var builtinPatterns = []struct {
	name  string
	regex string
	group int
}{
	{name: "private-key", regex: `(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`},
	{name: "github-token", regex: `\bgh[pousr]_[A-Za-z0-9]{36,255}\b`},
	{name: "github-fine-grained-token", regex: `\bgithub_pat_[A-Za-z0-9_]{22,255}\b`},
	{name: "aws-access-key-id", regex: `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`},
	{name: "openai-api-key", regex: `\bsk-[A-Za-z0-9_-]{20,}`},
	// Only the password between "user:" and "@" is masked, so the URL stays
	// readable: postgres://app:[REDACTED]@db:5432/prod.
	{name: "url-password", regex: `\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:([^\s/@]+)@`, group: 1},
}

// Redactor masks secrets in text: exact values of loaded secrets, built-in
// credential formats, and custom patterns. It is immutable after construction
// and safe for concurrent use.
type Redactor struct {
	layers []redactLayer
}

type redactLayer struct {
	re    *regexp.Regexp
	group int
}

// NewRedactor compiles all redaction layers once. Empty secrets are ignored;
// invalid custom patterns, or patterns that match the empty string, are errors.
func NewRedactor(exactSecrets []string, customPatterns []Pattern) (*Redactor, error) {
	var layers []redactLayer

	if re := exactSecretsRegexp(exactSecrets); re != nil {
		layers = append(layers, redactLayer{re: re})
	}

	for _, p := range builtinPatterns {
		layers = append(layers, redactLayer{re: regexp.MustCompile(p.regex), group: p.group})
	}

	for i, p := range customPatterns {
		if strings.TrimSpace(p.Name) == "" {
			return nil, fmt.Errorf("custom pattern %d: name is required", i)
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("custom pattern %q: invalid regex: %w", p.Name, err)
		}
		// A pattern like "a*" matches between every character and would bury
		// the whole output under placeholders.
		if re.MatchString("") {
			return nil, fmt.Errorf("custom pattern %q: regex must not match the empty string", p.Name)
		}
		layers = append(layers, redactLayer{re: re})
	}

	return &Redactor{layers: layers}, nil
}

// Redact returns input with every secret replaced by Redacted, and the number
// of replacements made.
func (r *Redactor) Redact(input string) (output string, count int) {
	output = input
	for _, layer := range r.layers {
		var n int
		output, n = layer.apply(output)
		count += n
	}
	return output, count
}

func (l redactLayer) apply(s string) (string, int) {
	matches := l.re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s, 0
	}

	var b strings.Builder
	last, count := 0, 0
	for _, m := range matches {
		start, end := m[2*l.group], m[2*l.group+1]
		if start < 0 {
			continue // the masked group did not participate in this match
		}
		b.WriteString(s[last:start])
		b.WriteString(Redacted)
		last = end
		count++
	}
	b.WriteString(s[last:])
	return b.String(), count
}

// exactSecretsRegexp builds one alternation of all secret values, longest
// first, so a secret that contains another is masked whole rather than leaving
// its tail behind.
func exactSecretsRegexp(secrets []string) *regexp.Regexp {
	quoted := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			quoted = append(quoted, s)
		}
	}
	if len(quoted) == 0 {
		return nil
	}

	slices.SortFunc(quoted, func(a, b string) int { return len(b) - len(a) })
	for i, s := range quoted {
		quoted[i] = regexp.QuoteMeta(s)
	}
	return regexp.MustCompile(strings.Join(quoted, "|"))
}

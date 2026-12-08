// Package config loads, validates, and resolves secrets for vuzol configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// ActionAllow permits tool calls unless denied by an explicit rule.
	ActionAllow = "allow"
	// ActionDeny blocks tool calls unless permitted by an explicit rule.
	ActionDeny = "deny"
)

// Config represents the root structure of config.yaml.
type Config struct {
	Audit     AuditConfig             `yaml:"audit"`
	Policy    PolicyConfig            `yaml:"policy"`
	Redaction RedactionConfig         `yaml:"redaction"`
	Servers   map[string]ServerConfig `yaml:"servers"`

	secretValues []string
}

// AuditConfig configures JSONL audit logging.
type AuditConfig struct {
	Path         string `yaml:"path"`
	LogArguments *bool  `yaml:"log_arguments"`
}

// LogArgumentsEnabled reports whether redacted tool arguments should be logged.
func (a AuditConfig) LogArgumentsEnabled() bool {
	if a.LogArguments == nil {
		return true
	}
	return *a.LogArguments
}

// PolicyConfig defines default behavior and allow/deny tool rules.
type PolicyConfig struct {
	DefaultAction string       `yaml:"default_action"`
	Allow         []RuleConfig `yaml:"allow"`
	Deny          []RuleConfig `yaml:"deny"`
}

// RuleConfig matches a tool name glob and optional argument regex.
type RuleConfig struct {
	Name      string `yaml:"name"`
	Tool      string `yaml:"tool"`
	ArgsRegex string `yaml:"args_regex"`
}

// RedactionConfig defines user-supplied redaction regex patterns.
type RedactionConfig struct {
	CustomPatterns []PatternConfig `yaml:"custom_patterns"`
}

// PatternConfig defines a named regular expression for leak masking.
type PatternConfig struct {
	Name  string `yaml:"name"`
	Regex string `yaml:"regex"`
}

// ServerConfig defines an upstream stdio MCP server and its isolated secrets.
type ServerConfig struct {
	Command         string            `yaml:"command"`
	Args            []string          `yaml:"args"`
	Secrets         map[string]string `yaml:"secrets"`
	ResolvedSecrets map[string]string `yaml:"-"`
}

// DefaultPath returns the default XDG path to config.yaml.
func DefaultPath() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "vuzol", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "vuzol", "config.yaml"), nil
}

// DefaultAuditPath returns the default XDG path to audit.jsonl.
func DefaultAuditPath() (string, error) {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "vuzol", "audit.jsonl"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", "vuzol", "audit.jsonl"), nil
}

// Load reads, validates, and resolves secrets for the config file at path.
// When path is empty, DefaultPath is used.
func Load(path string) (*Config, error) {
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return nil, err
		}
	}

	expandedPath, err := expandHome(path)
	if err != nil {
		return nil, fmt.Errorf("expand config path: %w", err)
	}

	f, err := os.Open(filepath.Clean(expandedPath))
	if err != nil {
		return nil, fmt.Errorf("open config %q: %w", expandedPath, err)
	}
	defer func() {
		_ = f.Close()
	}()

	var cfg Config
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config %q: %w", expandedPath, err)
	}

	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.resolveSecrets(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// SecretValues returns a deduplicated copy of all resolved secret values.
func (c *Config) SecretValues() []string {
	if len(c.secretValues) == 0 {
		return nil
	}
	out := make([]string, len(c.secretValues))
	copy(out, c.secretValues)
	return out
}

func (c *Config) applyDefaults() error {
	if c.Policy.DefaultAction == "" {
		c.Policy.DefaultAction = ActionAllow
	}

	if c.Audit.Path == "" {
		defaultAudit, err := DefaultAuditPath()
		if err != nil {
			return err
		}
		c.Audit.Path = defaultAudit
	} else {
		expanded, err := expandHome(c.Audit.Path)
		if err != nil {
			return fmt.Errorf("expand audit path: %w", err)
		}
		c.Audit.Path = expanded
	}

	if c.Audit.LogArguments == nil {
		enabled := true
		c.Audit.LogArguments = &enabled
	}

	return nil
}

func expandHome(path string) (string, error) {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if path == "~" {
		return home, nil
	}
	return filepath.Join(home, path[2:]), nil
}

package config

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

var validServerName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// Validate checks structural, regex, glob, and naming constraints on Config.
func (c *Config) Validate() error {
	if c.Policy.DefaultAction != ActionAllow && c.Policy.DefaultAction != ActionDeny {
		return fmt.Errorf("policy.default_action must be %q or %q, got %q", ActionAllow, ActionDeny, c.Policy.DefaultAction)
	}

	if err := validateRules("policy.allow", c.Policy.Allow); err != nil {
		return err
	}
	if err := validateRules("policy.deny", c.Policy.Deny); err != nil {
		return err
	}

	for i, p := range c.Redaction.CustomPatterns {
		if strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("redaction.custom_patterns[%d].name is required", i)
		}
		if p.Regex == "" {
			return fmt.Errorf("redaction.custom_patterns[%d].regex is required", i)
		}
		if _, err := regexp.Compile(p.Regex); err != nil {
			return fmt.Errorf("redaction.custom_patterns[%d] (%s) invalid regex: %w", i, p.Name, err)
		}
	}

	for name, srv := range c.Servers {
		if !validServerName.MatchString(name) || strings.Contains(name, "__") {
			return fmt.Errorf("servers.%q: name must match [a-zA-Z0-9_-]+ and not contain \"__\"", name)
		}
		if strings.TrimSpace(srv.Command) == "" {
			return fmt.Errorf("servers.%s.command is required", name)
		}
		for envKey, ref := range srv.Secrets {
			if strings.TrimSpace(envKey) == "" {
				return fmt.Errorf("servers.%s.secrets contains an empty variable name", name)
			}
			if !hasValidSecretPrefix(ref) {
				return fmt.Errorf("servers.%s.secrets.%s must use %q or %q prefix (plaintext secrets are not allowed)", name, envKey, secretPrefixEnv, secretPrefixFile)
			}
		}
	}

	return nil
}

func validateRules(section string, rules []RuleConfig) error {
	for i, r := range rules {
		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("%s[%d].tool is required", section, i)
		}
		if _, err := path.Match(r.Tool, ""); err != nil {
			return fmt.Errorf("%s[%d] (%s) invalid tool glob %q: %w", section, i, r.Name, r.Tool, err)
		}
		if r.ArgsRegex != "" {
			if _, err := regexp.Compile(r.ArgsRegex); err != nil {
				return fmt.Errorf("%s[%d] (%s) invalid args_regex: %w", section, i, r.Name, err)
			}
		}
	}
	return nil
}

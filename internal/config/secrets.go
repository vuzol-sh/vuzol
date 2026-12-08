package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	secretPrefixEnv  = "env:"
	secretPrefixFile = "file:"
)

func hasValidSecretPrefix(ref string) bool {
	return strings.HasPrefix(ref, secretPrefixEnv) || strings.HasPrefix(ref, secretPrefixFile)
}

func (c *Config) resolveSecrets() error {
	seen := make(map[string]struct{})

	for serverName, srv := range c.Servers {
		if len(srv.Secrets) == 0 {
			continue
		}

		resolved := make(map[string]string, len(srv.Secrets))
		for envKey, ref := range srv.Secrets {
			val, err := resolveSecretRef(ref)
			if err != nil {
				return fmt.Errorf("servers.%s.secrets.%s: %w", serverName, envKey, err)
			}
			resolved[envKey] = val
			seen[val] = struct{}{}
		}

		srv.ResolvedSecrets = resolved
		c.Servers[serverName] = srv
	}

	if len(seen) > 0 {
		values := make([]string, 0, len(seen))
		for v := range seen {
			values = append(values, v)
		}
		sort.Strings(values)
		c.secretValues = values
	}

	return nil
}

func resolveSecretRef(ref string) (string, error) {
	switch {
	case strings.HasPrefix(ref, secretPrefixEnv):
		varName := strings.TrimPrefix(ref, secretPrefixEnv)
		if varName == "" {
			return "", fmt.Errorf("empty environment variable name")
		}
		val, ok := os.LookupEnv(varName)
		if !ok || val == "" {
			return "", fmt.Errorf("environment variable %q is not set or empty", varName)
		}
		return val, nil

	case strings.HasPrefix(ref, secretPrefixFile):
		rawPath := strings.TrimPrefix(ref, secretPrefixFile)
		if rawPath == "" {
			return "", fmt.Errorf("empty secret file path")
		}
		filePath, err := expandHome(rawPath)
		if err != nil {
			return "", fmt.Errorf("expand secret path: %w", err)
		}
		cleanPath := filepath.Clean(filePath)
		info, err := os.Stat(cleanPath)
		if err != nil {
			return "", fmt.Errorf("stat secret file %q: %w", cleanPath, err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("secret file %q has insecure permissions %04o (must not be accessible by group or others, e.g. 0600)", cleanPath, info.Mode().Perm())
		}
		data, err := os.ReadFile(cleanPath)
		if err != nil {
			return "", fmt.Errorf("read secret file %q: %w", cleanPath, err)
		}
		val := strings.TrimSpace(string(data))
		if val == "" {
			return "", fmt.Errorf("secret file %q is empty", cleanPath)
		}
		return val, nil

	default:
		return "", fmt.Errorf("unsupported secret reference %q", ref)
	}
}

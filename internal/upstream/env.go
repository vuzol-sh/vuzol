// Package upstream manages isolated stdio MCP server child processes.
package upstream

import (
	"os"
	"sort"
)

// MinimalEnvVars lists the minimal host environment variables forwarded to child
// processes so standard runtimes (node, python, go) can execute without leaking
// host secrets.
var MinimalEnvVars = []string{
	"PATH",
	"HOME",
	"TMPDIR",
	"LANG",
	"LC_ALL",
	"USER",
}

// BuildEnv constructs a stripped environment containing only present minimal OS
// variables and the server's explicit secrets.
func BuildEnv(secrets map[string]string) []string {
	merged := make(map[string]string, len(MinimalEnvVars)+len(secrets))

	for _, key := range MinimalEnvVars {
		if val, ok := os.LookupEnv(key); ok {
			merged[key] = val
		}
	}

	for key, val := range secrets {
		merged[key] = val
	}

	keys := make([]string, 0, len(merged))
	for key := range merged {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+merged[key])
	}
	return env
}

package cli

import (
	"fmt"

	"github.com/vuzol-sh/vuzol/internal/config"
)

// validate checks everything serve would check before starting servers:
// YAML structure, server names, secrets (env:/file: must resolve), tool
// globs and every regex in policy and redaction. Nothing is started and no
// files are created.
//
// It returns a one-line summary for the user on success.
func validate(path string) (string, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return "", fmt.Errorf("load config: %w", err)
	}
	if _, _, err := buildPolicy(cfg); err != nil {
		return "", err
	}

	return fmt.Sprintf("config OK: %d server(s), %d allow rule(s), %d deny rule(s), %d custom redaction pattern(s)",
		len(cfg.Servers), len(cfg.Policy.Allow), len(cfg.Policy.Deny), len(cfg.Redaction.CustomPatterns)), nil
}

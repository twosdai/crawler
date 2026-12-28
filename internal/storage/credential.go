package storage

import (
	"os"
	"path/filepath"
	"strings"
)

// Credential reads a systemd credential, falling back to the legacy environment value.
func Credential(getenv func(string) string, name, env string) string {
	if dir := getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	return getenv(env)
}

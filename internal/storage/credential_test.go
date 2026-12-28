package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredential(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"CREDENTIALS_DIRECTORY": dir, "LEGACY": "fallback"}
	get := func(name string) string { return env[name] }
	if got := Credential(get, "test-key", "LEGACY"); got != "fallback" {
		t.Fatalf("missing credential: got %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "test-key"), []byte("from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := Credential(get, "test-key", "LEGACY"); got != "from-file" {
		t.Fatalf("credential precedence: got %q", got)
	}
	delete(env, "CREDENTIALS_DIRECTORY")
	delete(env, "LEGACY")
	if got := Credential(get, "test-key", "LEGACY"); got != "" {
		t.Fatal("unset credential should be empty")
	}
}

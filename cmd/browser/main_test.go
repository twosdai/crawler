package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "llm-api-key"), []byte("key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"DATABASE_URL": "postgres://x", "CRAWLER_LLM_API_KEY": "ignored"}
	load := func(args ...string) (config, error) {
		return loadConfig(args, func(name string) string { return env[name] })
	}
	cfg, err := load()
	if err != nil || cfg.apiKey != "" || cfg.user != "daniel" || cfg.model != defaultModel {
		t.Fatalf("defaults = %+v, %v", cfg, err)
	}
	env["CREDENTIALS_DIRECTORY"] = dir
	if cfg, err = load("-addr=10.0.0.1:8090"); err != nil || cfg.apiKey != "key" {
		t.Fatalf("credential = %q, %v", cfg.apiKey, err)
	}
	if _, err := load("-ai-endpoint=https://openrouter.ai:443/api/v1"); err != nil {
		t.Errorf("explicit HTTPS port rejected: %v", err)
	}
	if _, err := load("-ai-endpoint=https://openrouter.ai:8443/api/v1"); err == nil {
		t.Error("non-default HTTPS port accepted")
	}
	for _, addr := range []string{"0.0.0.0:8090", "203.0.113.5:8090", ":8090"} {
		if _, err := load("-addr=" + addr); err == nil {
			t.Errorf("public address %q accepted", addr)
		}
	}
}

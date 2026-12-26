package main

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/twosdai/crawler/internal/storage"
)

func TestLoadConfig(t *testing.T) {
	addr, cfg, err := loadConfig(func(string) string { return "" })
	if err != nil || addr != "127.0.0.1:8080" || cfg.Store == nil || len(cfg.Keys) != 0 {
		t.Fatalf("unexpected default config: %s %v", addr, err)
	}
	if _, total, err := cfg.Store.ListAttacks(context.Background(), storage.AttackFilter{}); err != nil || total == 0 {
		t.Fatalf("missing demo data: %d %v", total, err)
	}

	values := map[string]string{"API_ADDR": "0.0.0.0:8080", "API_RATE_LIMIT_RPM": "24",
		"API_KEYS": "raw:example:read,samples:raw;reader:example2:read"}
	addr, cfg, err = loadConfig(func(key string) string { return values[key] })
	if err != nil || addr != values["API_ADDR"] || cfg.Store != nil || cfg.RateLimitRPM != 24 ||
		len(cfg.Keys) != 2 || cfg.Keys[0].Hash != sha256.Sum256([]byte("example")) || len(cfg.Keys[0].Scopes) != 2 {
		t.Fatalf("unexpected configured values: %s %v", addr, err)
	}
	for _, tc := range []struct{ name, value, want string }{
		{"API_ADDR", "missing-port", "host:port"},
		{"API_SEED_DEMO", "invalid", "boolean"},
		{"API_SEED_DEMO", "true", "loopback"},
		{"API_RATE_LIMIT_RPM", "0", "positive"},
		{"API_KEYS", "raw:example:unknown", "invalid scope"},
		{"API_KEYS", "raw:example:read;reader:example:read", "duplicate"},
		{"API_KEYS", "raw:example", "name:secret:scopes"},
	} {
		_, _, err := loadConfig(func(key string) string {
			if key == tc.name {
				return tc.value
			}
			return values[key]
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "example") {
			t.Errorf("%s: expected %q without key material, got %v", tc.name, tc.want, err)
		}
	}
}

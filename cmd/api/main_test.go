package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/storage"
)

func TestLoadConfig(t *testing.T) {
	listener, cfg, err := loadConfig(func(string) string { return "" })
	addr := listener.addr
	if err != nil || addr != "127.0.0.1:8080" || cfg.Store == nil || len(cfg.Keys) != 0 {
		t.Fatalf("unexpected default config: %s %v", addr, err)
	}
	if _, total, err := cfg.Store.ListAttacks(context.Background(), storage.AttackFilter{}); err != nil || total == 0 {
		t.Fatalf("missing demo data: %d %v", total, err)
	}

	values := map[string]string{"API_ADDR": "0.0.0.0:8080", "API_RATE_LIMIT_RPM": "24",
		"API_ALLOW_INSECURE_REMOTE": "true",
		"API_KEYS":                  "raw:example:read,samples:raw;reader:example2:read"}
	listener, cfg, err = loadConfig(func(key string) string { return values[key] })
	addr = listener.addr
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

func TestListenerConfig(t *testing.T) {
	for _, tc := range []struct {
		name, addr, cert, key, allow, wantErr string
	}{
		{name: "localhost", addr: "localhost:8080"},
		{name: "IPv4 loopback", addr: "127.0.0.1:8080"},
		{name: "IPv6 loopback", addr: "[::1]:8080"},
		{name: "wildcard", addr: ":8080", wantErr: "refusing plaintext HTTP"},
		{name: "non-loopback", addr: "192.0.2.3:8080", wantErr: "refusing plaintext HTTP"},
		{name: "hostname", addr: "api.example:8080", wantErr: "refusing plaintext HTTP"},
		{name: "disabled override", addr: ":8080", allow: "false", wantErr: "refusing plaintext HTTP"},
		{name: "explicit override", addr: ":8080", allow: "true"},
		{name: "TLS", addr: ":8080", cert: "cert.pem", key: "key.pem"},
		{name: "TLS without key", addr: ":8080", cert: "cert.pem", allow: "true", wantErr: "must be set together"},
		{name: "TLS without cert", addr: "localhost:8080", key: "key.pem", wantErr: "must be set together"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"API_ADDR": tc.addr, "API_TLS_CERT_FILE": tc.cert,
				"API_TLS_KEY_FILE": tc.key, "API_ALLOW_INSECURE_REMOTE": tc.allow}
			listener, _, err := loadConfig(func(key string) string { return env[key] })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil || listener.addr != tc.addr || listener.certFile != tc.cert || listener.keyFile != tc.key {
				t.Fatalf("unexpected listener config: %+v, %v", listener, err)
			}
		})
	}
}

func TestDatabaseConfig(t *testing.T) {
	for _, tc := range []struct {
		value string
		seed  bool
	}{{}, {"false", false}, {"true", true}} {
		env := map[string]string{"DATABASE_URL": "postgres://localhost/crawler", "API_SEED_DEMO": tc.value}
		listener, cfg, err := loadConfig(func(key string) string { return env[key] })
		if err != nil || listener.databaseURL != env["DATABASE_URL"] || listener.seedDemo != tc.seed || cfg.Store != nil {
			t.Fatalf("database config with API_SEED_DEMO=%q: seed=%v store=%T err=%v", tc.value, listener.seedDemo, cfg.Store, err)
		}
	}
}

func TestServeTLSDoesNotFallBackToHTTP(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	server := &http.Server{Addr: "127.0.0.1:0"}
	listener := listenerConfig{certFile: filepath.Join(dir, "missing-cert.pem"), keyFile: filepath.Join(dir, "missing-key.pem")}
	if err := serve(ctx, server, listener); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing certificate error, got %v", err)
	}
}

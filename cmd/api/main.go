package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/twosdai/crawler/internal/api"
	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/storage"
)

type listenerConfig struct {
	addr, certFile, keyFile string
	databaseURL             string
	seedDemo                bool
}

func main() {
	logger := observability.NewServiceLogger(os.Stdout, "crawler-api", observability.ParseLogLevel(os.Getenv("LOG_LEVEL")))
	listener, cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("invalid API configuration", "error", err)
		os.Exit(1)
	}
	cfg.Logger = logger
	cfg.Metrics = observability.NewRegistry()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if listener.databaseURL != "" {
		startup, cancel := context.WithTimeout(ctx, 15*time.Second)
		db, err := storage.OpenPostgres(startup, listener.databaseURL)
		if err != nil {
			cancel()
			logger.Error("starting API database", "error", err)
			os.Exit(1)
		}
		defer func() { _ = db.Close() }()
		store := storage.NewPostgresStore(db)
		if listener.seedDemo {
			err = store.SeedDemo(startup)
		}
		cancel()
		if err != nil {
			_ = db.Close()
			logger.Error("seeding API demo data", "error", err)
			os.Exit(1)
		}
		cfg.Store = store
	}
	server := &http.Server{
		Addr:              listener.addr,
		Handler:           api.NewHandlerWithConfig(cfg),
		ReadHeaderTimeout: 5 * time.Second,
	}

	logger.Info("starting API", "addr", server.Addr)
	if err := serve(ctx, server, listener); err != nil {
		logger.Error("API stopped", "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, server *http.Server, listener listenerConfig) error {
	done := make(chan error, 1)
	go func() {
		if listener.certFile != "" {
			done <- server.ListenAndServeTLS(listener.certFile, listener.keyFile)
			return
		}
		done <- server.ListenAndServe()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		err := <-done
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func loadConfig(getenv func(string) string) (listenerConfig, api.Config, error) {
	var cfg api.Config
	listener := listenerConfig{
		addr: getenv("API_ADDR"), certFile: getenv("API_TLS_CERT_FILE"), keyFile: getenv("API_TLS_KEY_FILE"),
		databaseURL: storage.Credential(getenv, "database-url", "DATABASE_URL"),
	}
	if listener.addr == "" {
		listener.addr = "127.0.0.1:8080"
	}
	host, _, err := net.SplitHostPort(listener.addr)
	if err != nil {
		return listener, cfg, errors.New("API_ADDR must be host:port")
	}
	ip, _ := netip.ParseAddr(host)
	local := strings.EqualFold(host, "localhost") || ip.Unmap().IsLoopback()
	if (listener.certFile == "") != (listener.keyFile == "") {
		return listener, cfg, errors.New("API_TLS_CERT_FILE and API_TLS_KEY_FILE must be set together")
	}
	seed := local && listener.databaseURL == ""
	if value := getenv("API_SEED_DEMO"); value != "" {
		seed, err = strconv.ParseBool(value)
		if err != nil {
			return listener, cfg, errors.New("API_SEED_DEMO must be a boolean")
		}
	}
	if seed && !local {
		return listener, cfg, errors.New("API_SEED_DEMO requires a loopback address in API_ADDR")
	}
	if !local && listener.certFile == "" && getenv("API_ALLOW_INSECURE_REMOTE") != "true" {
		return listener, cfg, errors.New("refusing plaintext HTTP on a non-loopback address: set API_TLS_CERT_FILE and API_TLS_KEY_FILE or explicitly set API_ALLOW_INSECURE_REMOTE=true")
	}
	listener.seedDemo = seed
	if seed && listener.databaseURL == "" {
		cfg.Store = storage.NewSampleMemoryStore()
	}
	if value := getenv("API_RATE_LIMIT_RPM"); value != "" {
		rpm, err := strconv.ParseInt(value, 10, 32)
		if err != nil || rpm <= 0 {
			return listener, cfg, errors.New("API_RATE_LIMIT_RPM must be a positive integer")
		}
		cfg.RateLimitRPM = int(rpm)
	}
	cfg.Keys, err = parseKeys(storage.Credential(getenv, "api-keys", "API_KEYS"))
	return listener, cfg, err
}

func parseKeys(value string) ([]api.APIKey, error) {
	if value == "" {
		return nil, nil
	}
	var keys []api.APIKey
	names := make(map[string]bool)
	hashes := make(map[[sha256.Size]byte]bool)
	for i, entry := range strings.Split(value, ";") {
		name, rest, ok := strings.Cut(entry, ":")
		secret, scopeList, hasScopes := strings.Cut(rest, ":")
		if !ok || !hasScopes || name == "" || secret == "" || strings.ContainsAny(secret, " \t\r\n") {
			return nil, fmt.Errorf("API_KEYS entry %d must be name:secret:scopes", i+1)
		}
		scopes := strings.Split(scopeList, ",")
		for _, scope := range scopes {
			if scope != "read" && scope != "samples:raw" {
				return nil, fmt.Errorf("API_KEYS entry %d has an invalid scope", i+1)
			}
		}
		hash := sha256.Sum256([]byte(secret))
		if names[name] || hashes[hash] {
			return nil, fmt.Errorf("API_KEYS entry %d has a duplicate name or secret", i+1)
		}
		names[name], hashes[hash] = true, true
		keys = append(keys, api.APIKey{Name: name, Hash: hash, Scopes: scopes})
	}
	return keys, nil
}

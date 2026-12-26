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

func main() {
	logger := observability.NewLogger(os.Stdout)
	addr, cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("invalid API configuration", "error", err)
		os.Exit(1)
	}
	cfg.Logger = logger
	server := &http.Server{
		Addr:              addr,
		Handler:           api.NewHandlerWithConfig(cfg),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Info("starting API", "addr", server.Addr)
	if err := serve(ctx, server); err != nil {
		logger.Error("API stopped", "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, server *http.Server) error {
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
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

func loadConfig(getenv func(string) string) (string, api.Config, error) {
	var cfg api.Config
	addr := getenv("API_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", cfg, errors.New("API_ADDR must be host:port")
	}
	ip, _ := netip.ParseAddr(host)
	local := ip.Unmap().IsLoopback()
	seed := local
	if value := getenv("API_SEED_DEMO"); value != "" {
		seed, err = strconv.ParseBool(value)
		if err != nil {
			return "", cfg, errors.New("API_SEED_DEMO must be a boolean")
		}
	}
	if seed && !local {
		return "", cfg, errors.New("API_SEED_DEMO requires a loopback IP in API_ADDR")
	}
	if seed {
		cfg.Store = storage.NewSampleMemoryStore()
	}
	if value := getenv("API_RATE_LIMIT_RPM"); value != "" {
		rpm, err := strconv.ParseInt(value, 10, 32)
		if err != nil || rpm <= 0 {
			return "", cfg, errors.New("API_RATE_LIMIT_RPM must be a positive integer")
		}
		cfg.RateLimitRPM = int(rpm)
	}
	cfg.Keys, err = parseKeys(getenv("API_KEYS"))
	return addr, cfg, err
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

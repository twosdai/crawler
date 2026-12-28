// Command browser serves the private malware browser.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/twosdai/crawler/internal/browser"
	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

const (
	defaultEndpoint = "https://openrouter.ai/api/v1"
	defaultModel    = "openai/gpt-4o-mini"
)

type config struct {
	addr, grafanaURL, user, endpoint, model, databaseURL, apiKey string
	budget                                                       int64
}

func main() {
	logger := observability.NewServiceLogger(os.Stdout, "crawler-browser", observability.ParseLogLevel(os.Getenv("LOG_LEVEL")))
	cfg, err := loadConfig(os.Args[1:], os.Getenv)
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		startup, cancel := context.WithTimeout(ctx, 15*time.Second)
		db, openErr := storage.OpenPostgres(startup, cfg.databaseURL)
		cancel()
		if err = openErr; err == nil {
			defer func() { _ = db.Close() }()
			var handler http.Handler
			if handler, err = newHandler(cfg, storage.NewPostgresStore(db)); err == nil {
				logger.Info("starting malware browser", "addr", cfg.addr, "ai_enabled", cfg.apiKey != "")
				err = serve(ctx, &http.Server{Addr: cfg.addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
					ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second})
			}
		}
	}
	if err != nil {
		logger.Error("malware browser stopped", "error", err)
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
		return server.Shutdown(shutdown)
	}
}

func newHandler(cfg config, store *storage.PostgresStore) (http.Handler, error) {
	options := browser.Config{Store: store, Annotations: store, Auth: browser.GrafanaAuth{URL: cfg.grafanaURL}, User: cfg.user, Model: cfg.model}
	if cfg.apiKey != "" {
		provider, err := pipeline.NewOpenAICompatibleProvider(pipeline.OpenAICompatibleConfig{
			Endpoint: cfg.endpoint, APIKey: cfg.apiKey, Model: cfg.model,
			DailyTokenBudget: cfg.budget, Ledger: store.TokenLedger("browser"),
		})
		if err != nil {
			return nil, fmt.Errorf("init LLM provider: %w", err)
		}
		options.Asker = provider
	}
	return browser.NewHandler(options)
}

func loadConfig(args []string, getenv func(string) string) (config, error) {
	env := func(name, fallback string) string {
		if value := getenv(name); value != "" {
			return value
		}
		return fallback
	}
	cfg := config{databaseURL: storage.Credential(getenv, "database-url", "DATABASE_URL")}
	fs := flag.NewFlagSet("browser", flag.ContinueOnError)
	fs.StringVar(&cfg.addr, "addr", env("BROWSER_ADDR", "127.0.0.1:8090"), "private listen address")
	fs.StringVar(&cfg.grafanaURL, "grafana-url", env("BROWSER_GRAFANA_URL", "http://127.0.0.1:3000"), "Grafana used to check logins")
	fs.StringVar(&cfg.user, "user", env("BROWSER_USER", "daniel"), "the only Grafana login allowed")
	fs.StringVar(&cfg.endpoint, "ai-endpoint", env("CRAWLER_LLM_ENDPOINT", defaultEndpoint), "OpenAI-compatible API base URL")
	fs.StringVar(&cfg.model, "ai-model", env("CRAWLER_LLM_MODEL", defaultModel), "model identifier")
	budget := fs.String("ai-daily-token-budget", env("CRAWLER_AI_DAILY_TOKEN_BUDGET", "0"), "daily token cap (0 uses the default)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	var err error
	if cfg.budget, err = strconv.ParseInt(*budget, 10, 64); err != nil || cfg.budget < 0 {
		return cfg, errors.New("AI daily token budget must be a non-negative integer")
	}
	if cfg.databaseURL == "" {
		return cfg, errors.New("DATABASE_URL is required")
	}
	host, _, err := net.SplitHostPort(cfg.addr)
	if err != nil {
		return cfg, errors.New("listen address must be host:port")
	}
	ip, _ := netip.ParseAddr(host)
	if !ip.IsLoopback() && !ip.IsPrivate() && !strings.EqualFold(host, "localhost") && getenv("BROWSER_ALLOW_INSECURE_REMOTE") != "true" {
		return cfg, errors.New("listen address must be loopback or private")
	}
	if u, err := url.Parse(cfg.grafanaURL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return cfg, errors.New("grafana URL must be an http or https URL")
	}
	// The API key is only accepted as a systemd credential.
	if dir := getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		key, err := os.ReadFile(filepath.Join(dir, "llm-api-key"))
		switch {
		case err == nil:
			if cfg.apiKey = strings.TrimSpace(string(key)); cfg.apiKey == "" {
				return cfg, errors.New("llm-api-key credential is empty")
			}
		case !errors.Is(err, os.ErrNotExist):
			return cfg, fmt.Errorf("read llm-api-key credential: %w", err)
		}
	}
	if cfg.apiKey != "" {
		u, err := url.Parse(cfg.endpoint)
		if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), "openrouter.ai") ||
			(u.Port() != "" && u.Port() != "443") || u.User != nil {
			return cfg, errors.New("browser AI endpoint must be HTTPS on openrouter.ai")
		}
	}
	return cfg, nil
}

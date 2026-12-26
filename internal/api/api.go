package api

import (
	_ "embed"
	"log/slog"
	"net/http"
	"time"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/storage"
)

//go:embed openapi.yaml
var openAPI []byte

type Config struct {
	Store        storage.Store
	Keys         []APIKey
	RateLimitRPM int
	Now          func() time.Time
	Logger       *slog.Logger
}

func NewHandler() http.Handler {
	return NewHandlerWithConfig(Config{})
}

func NewHandlerWithConfig(cfg Config) http.Handler {
	if cfg.Store == nil {
		cfg.Store = storage.NewMemoryStore(storage.MemoryData{})
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	mux := http.NewServeMux()
	metrics := &observability.Registry{}
	h := queryHandler{store: cfg.Store, logger: cfg.Logger}
	auth := newAuthorizer(cfg)

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		metrics.RecordHealthCheck()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET /metrics", metrics)
	mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openAPI)
	})
	mux.HandleFunc("GET /v1/attacks", auth.requireRead(h.attacks))
	mux.HandleFunc("GET /v1/attacks/{id}/timeline", auth.requireRead(h.timeline))
	mux.HandleFunc("GET /v1/attacks/{id}/analysis", auth.requireRead(h.analysis))
	mux.HandleFunc("GET /v1/payloads/{sha256}", auth.requireRead(h.payload))
	mux.HandleFunc("GET /v1/trends", auth.requireRead(h.trends))
	return mux
}

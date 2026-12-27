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
	Metrics      *observability.Registry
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
	reg := cfg.Metrics
	if reg == nil {
		reg = observability.NewRegistry()
	}
	mux := http.NewServeMux()
	h := queryHandler{store: cfg.Store, logger: cfg.Logger}
	auth := newAuthorizer(cfg)
	handle := func(route string, handler http.Handler) {
		mux.Handle("GET "+route, observability.HTTPMiddleware(cfg.Logger, reg, route)(handler))
	}

	handle("/healthz", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reg.RecordHealthCheck()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	}))
	handle("/metrics", reg.Handler())
	handle("/openapi.yaml", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openAPI)
	}))
	handle("/v1/attacks", http.HandlerFunc(auth.requireRead(h.attacks)))
	handle("/v1/attacks/{id}/timeline", http.HandlerFunc(auth.requireRead(h.timeline)))
	handle("/v1/attacks/{id}/analysis", http.HandlerFunc(auth.requireRead(h.analysis)))
	handle("/v1/payloads/{sha256}", http.HandlerFunc(auth.requireRead(h.payload)))
	handle("/v1/trends", http.HandlerFunc(auth.requireRead(h.trends)))
	return mux
}

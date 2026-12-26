package api

import (
	"net/http"

	"github.com/twosdai/crawler/internal/observability"
)

func NewHandler() http.Handler {
	mux := http.NewServeMux()
	metrics := &observability.Registry{}

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		metrics.RecordHealthCheck()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET /metrics", metrics)
	return mux
}

package observability

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"
)

func NewLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil))
}

type Registry struct {
	healthChecks atomic.Uint64
}

func (r *Registry) RecordHealthCheck() {
	r.healthChecks.Add(1)
}

func (r *Registry) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w, "# HELP crawler_health_checks_total Number of API health checks.\n# TYPE crawler_health_checks_total counter\ncrawler_health_checks_total %d\n", r.healthChecks.Load())
}

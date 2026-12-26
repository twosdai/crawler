# Observability

The Go API emits structured JSON logs to stdout and serves `/healthz` and Prometheus metrics at `/metrics`. Run `go run ./cmd/api` and `prometheus --config.file=observability/prometheus.yml --web.listen-address=127.0.0.1:9090` on the same host to scrape the loopback API. A request to `/healthz` increments `crawler_health_checks_total`.

The local configuration does not ship logs, deploy a Prometheus instance or expose sensor or metrics endpoints publicly.

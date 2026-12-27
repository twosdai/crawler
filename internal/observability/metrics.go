package observability

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Registry struct {
	mu           sync.RWMutex
	healthChecks uint64
	scanErrors   uint64
	queueDepth   int64
	counters     map[counterKey]uint64
	histograms   map[histogramKey]histogram
	heartbeats   map[heartbeatKey]int64
}

type counterKey struct {
	name, first, second, third string
}

type histogramKey struct {
	name, route string
}

type heartbeatKey struct {
	sensor, region string
}

var durationBounds = [...]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300}

type histogram struct {
	buckets [len(durationBounds)]uint64
	count   uint64
	sum     float64
}

const (
	ingestion      = "crawler_ingestion_events_total"
	artifacts      = "crawler_artifacts_shipped_total"
	dedup          = "crawler_dedup_lookups_total"
	decompFailures = "crawler_decompilation_failures_total"
	decompDuration = "crawler_decompilation_duration_seconds"
	llmTokens      = "crawler_llm_tokens_total"
	llmDuration    = "crawler_llm_request_duration_seconds"
	httpRequests   = "crawler_http_requests_total"
	httpDuration   = "crawler_http_request_duration_seconds"
	heartbeat      = "crawler_sensor_last_heartbeat_timestamp_seconds"
	queueDepth     = "crawler_analysis_queue_depth"
	healthChecks   = "crawler_health_checks_total"
	scanErrors     = "crawler_sessionizer_scan_errors_total"
)

func NewRegistry() *Registry {
	return &Registry{}
}

func (r *Registry) RecordHealthCheck() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.healthChecks++
}

func (r *Registry) RecordSessionizerScanError() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scanErrors++
}

func (r *Registry) RecordIngestion(sensor, protocol string, count uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(counterKey{ingestion, sensor, protocol, ""}, count)
}

func (r *Registry) RecordArtifactShipped(sensor, status string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(counterKey{artifacts, sensor, status, ""}, 1)
}

func (r *Registry) SetQueueDepth(depth int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queueDepth = depth
}

func (r *Registry) RecordDedupLookup(hit bool) {
	result := "miss"
	if hit {
		result = "hit"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(counterKey{dedup, result, "", ""}, 1)
}

func (r *Registry) ObserveDecompilation(tool string, d time.Duration, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observe(histogramKey{name: decompDuration}, d)
	if err != nil {
		r.add(counterKey{decompFailures, tool, "", ""}, 1)
	}
}

func (r *Registry) ObserveLLMRequest(provider string, inputTokens, outputTokens uint64, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(counterKey{llmTokens, provider, "input", ""}, inputTokens)
	r.add(counterKey{llmTokens, provider, "output", ""}, outputTokens)
	r.observe(histogramKey{name: llmDuration}, d)
}

func (r *Registry) ObserveHTTPRequest(method, route string, status int, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(counterKey{httpRequests, method, route, strconv.Itoa(status)}, 1)
	r.observe(histogramKey{name: httpDuration, route: route}, d)
}

func (r *Registry) RecordSensorHeartbeat(sensor, region string, ts time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.heartbeats == nil {
		r.heartbeats = make(map[heartbeatKey]int64)
	}
	r.heartbeats[heartbeatKey{sensor, region}] = ts.Unix()
}

func (r *Registry) add(key counterKey, count uint64) {
	if r.counters == nil {
		r.counters = make(map[counterKey]uint64)
	}
	r.counters[key] += count
}

func (r *Registry) observe(key histogramKey, duration time.Duration) {
	if r.histograms == nil {
		r.histograms = make(map[histogramKey]histogram)
	}
	h := r.histograms[key]
	seconds := max(0, duration.Seconds())
	for i, bound := range durationBounds {
		if seconds <= bound {
			h.buckets[i]++
		}
	}
	h.count++
	h.sum += seconds
	r.histograms[key] = h
}

type metric struct {
	name, kind, help string
	labels           []string
}

// Keep the original health-check series last for existing scrapers and tests.
var metrics = []metric{
	{queueDepth, "gauge", "Current analysis queue depth.", nil},
	{artifacts, "counter", "Artifact shipment attempts by result.", []string{"sensor", "status"}},
	{decompDuration, "histogram", "Decompilation duration in seconds.", nil},
	{decompFailures, "counter", "Decompilation failures.", []string{"tool"}},
	{dedup, "counter", "Deduplication lookups.", []string{"result"}},
	{httpDuration, "histogram", "HTTP request duration in seconds.", []string{"route"}},
	{httpRequests, "counter", "HTTP requests by route and response status.", []string{"method", "route", "status"}},
	{ingestion, "counter", "Events ingested.", []string{"sensor", "protocol"}},
	{llmDuration, "histogram", "LLM request duration in seconds.", nil},
	{llmTokens, "counter", "LLM tokens used.", []string{"provider", "direction"}},
	{heartbeat, "gauge", "Timestamp of the last sensor heartbeat in Unix seconds.", []string{"sensor", "region"}},
	{scanErrors, "counter", "Failed Cowrie input scans, including job enqueue failures.", nil},
	{healthChecks, "counter", "Number of API health checks.", nil},
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func label(name, value string) string {
	return name + `="` + labelEscaper.Replace(value) + `"`
}

func labelSet(labels ...string) string {
	if len(labels) == 0 {
		return ""
	}
	return "{" + strings.Join(labels, ",") + "}"
}

func (r *Registry) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprint(w, r.exposition())
}

func (r *Registry) Handler() http.Handler {
	return r
}

func (r *Registry) exposition() string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var out strings.Builder
	for _, m := range metrics {
		fmt.Fprintf(&out, "# HELP %s %s\n# TYPE %s %s\n", m.name, m.help, m.name, m.kind)
		switch {
		case m.name == healthChecks:
			fmt.Fprintf(&out, "%s %d\n", m.name, r.healthChecks)
		case m.name == scanErrors:
			fmt.Fprintf(&out, "%s %d\n", m.name, r.scanErrors)
		case m.name == queueDepth:
			fmt.Fprintf(&out, "%s %d\n", m.name, r.queueDepth)
		case m.name == heartbeat:
			var lines []string
			for key, timestamp := range r.heartbeats {
				labels := labelSet(label("sensor", key.sensor), label("region", key.region))
				lines = append(lines, fmt.Sprintf("%s%s %d\n", m.name, labels, timestamp))
			}
			slices.Sort(lines)
			out.WriteString(strings.Join(lines, ""))
		case m.kind == "histogram":
			r.writeHistograms(&out, m)
		default:
			var lines []string
			for key, count := range r.counters {
				if key.name != m.name {
					continue
				}
				values := [...]string{key.first, key.second, key.third}
				labels := make([]string, len(m.labels))
				for i, name := range m.labels {
					labels[i] = label(name, values[i])
				}
				lines = append(lines, fmt.Sprintf("%s%s %d\n", m.name, labelSet(labels...), count))
			}
			slices.Sort(lines)
			out.WriteString(strings.Join(lines, ""))
		}
	}
	return out.String()
}

func (r *Registry) writeHistograms(out *strings.Builder, m metric) {
	var routes []string
	for key := range r.histograms {
		if key.name == m.name {
			routes = append(routes, key.route)
		}
	}
	if len(m.labels) == 0 && len(routes) == 0 {
		routes = append(routes, "")
	}
	slices.Sort(routes)
	for _, route := range routes {
		h := r.histograms[histogramKey{m.name, route}]
		var labels []string
		if len(m.labels) != 0 {
			labels = append(labels, label("route", route))
		}
		for i, bound := range durationBounds {
			fmt.Fprintf(out, "%s_bucket%s %d\n", m.name, labelSet(append(labels, label("le", strconv.FormatFloat(bound, 'f', -1, 64)))...), h.buckets[i])
		}
		fmt.Fprintf(out, "%s_bucket%s %d\n", m.name, labelSet(append(labels, label("le", "+Inf"))...), h.count)
		fmt.Fprintf(out, "%s_sum%s %s\n", m.name, labelSet(labels...), strconv.FormatFloat(h.sum, 'g', -1, 64))
		fmt.Fprintf(out, "%s_count%s %d\n", m.name, labelSet(labels...), h.count)
	}
}

func NewMetricsServer(addr string, reg *Registry) *http.Server {
	return newMetricsServer(addr, reg, nil)
}

func newMetricsServer(addr string, reg *Registry, logger *slog.Logger) *http.Server {
	if reg == nil {
		reg = NewRegistry()
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", HTTPMiddleware(logger, reg, "/metrics")(reg.Handler()))
	mux.Handle("GET /healthz", HTTPMiddleware(logger, reg, "/healthz")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reg.RecordHealthCheck()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprint(w, "ok\n")
	})))
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
}

func StartMetricsServer(addr string, reg *Registry, logger *slog.Logger) (func(), error) {
	if addr == "" {
		return func() {}, nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	server := newMetricsServer(addr, reg, logger)
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server stopped", "error", err)
		}
	}()
	return func() { _ = server.Close() }, nil
}

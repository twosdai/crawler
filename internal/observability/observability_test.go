package observability

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewLogger(t *testing.T) {
	var out bytes.Buffer
	NewLogger(&out).Info("started", "component", "api")

	var record map[string]string
	if err := json.Unmarshal(out.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["msg"] != "started" || record["component"] != "api" || record["level"] != "INFO" {
		t.Fatalf("unexpected log record: %v", record)
	}
}

func TestRegistry(t *testing.T) {
	var registry Registry
	req := httptest.NewRequest("GET", "/metrics", nil)
	initial := httptest.NewRecorder()
	registry.ServeHTTP(initial, req)
	if !strings.HasSuffix(initial.Body.String(), "crawler_health_checks_total 0\n") {
		t.Fatalf("unexpected initial metrics: %q", initial.Body.String())
	}

	registry.RecordHealthCheck()
	registry.RecordHealthCheck()
	rec := httptest.NewRecorder()
	registry.ServeHTTP(rec, req)
	if got := rec.Header().Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("unexpected content type: %q", got)
	}
	if !strings.HasSuffix(rec.Body.String(), "crawler_health_checks_total 2\n") {
		t.Fatalf("unexpected metrics: %q", rec.Body.String())
	}
}

func TestServiceLogger(t *testing.T) {
	for input, want := range map[string]slog.Level{
		"": slog.LevelInfo, "info": slog.LevelInfo, "unknown": slog.LevelInfo,
		" DEBUG ": slog.LevelDebug, "warn": slog.LevelWarn, "error": slog.LevelError,
	} {
		if got := ParseLogLevel(input); got != want {
			t.Errorf("ParseLogLevel(%q) = %v, want %v", input, got, want)
		}
	}

	var out bytes.Buffer
	logger := NewServiceLogger(&out, "crawler-worker", slog.LevelWarn)
	logger.Info("filtered")
	logger.Warn("retrying", "operation", "ship")
	var record map[string]string
	if err := json.Unmarshal(out.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["service"] != "crawler-worker" || record["level"] != "WARN" ||
		record["msg"] != "retrying" || record["operation"] != "ship" {
		t.Fatalf("unexpected log record: %v", record)
	}
}

func TestHTTPMiddleware(t *testing.T) {
	for _, tc := range []struct {
		name   string
		send   func(http.ResponseWriter)
		status int
	}{
		{"empty", func(http.ResponseWriter) {}, http.StatusOK},
		{"implicit", func(w http.ResponseWriter) { _, _ = w.Write([]byte("ok")) }, http.StatusOK},
		{"error", func(w http.ResponseWriter) { http.Error(w, "failure", http.StatusServiceUnavailable) }, http.StatusServiceUnavailable},
		{"flush", func(w http.ResponseWriter) {
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusBadRequest)
		}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			reg := NewRegistry()
			handler := HTTPMiddleware(NewServiceLogger(&logs, "crawler-api", slog.LevelInfo), reg, "/v1/session/{id}")(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tc.send(w) }))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/session/123?token=not-logged", nil))
			var record struct {
				Service  string
				Method   string
				Route    string
				Path     string
				Status   int
				Duration *float64 `json:"duration_ms"`
			}
			if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if record.Service != "crawler-api" || record.Method != "GET" || record.Route != "/v1/session/{id}" ||
				record.Path != "/v1/session/123" || record.Status != tc.status || record.Status != rec.Result().StatusCode ||
				record.Duration == nil || *record.Duration < 0 || strings.Contains(logs.String(), "not-logged") {
				t.Fatalf("unexpected log/status: %s (%d)", logs.String(), rec.Result().StatusCode)
			}
			if !strings.Contains(reg.exposition(), `crawler_http_request_duration_seconds_count{route="/v1/session/{id}"} 1`) {
				t.Fatal(reg.exposition())
			}
		})
	}
	HTTPMiddleware(nil, nil, "")(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func TestRegistryMetrics(t *testing.T) {
	reg := NewRegistry()
	empty := reg.exposition()
	for _, line := range []string{
		"crawler_analysis_queue_depth 0",
		"crawler_decompilation_duration_seconds_count 0",
		"crawler_llm_request_duration_seconds_count 0",
	} {
		if !strings.Contains(empty, line+"\n") {
			t.Errorf("missing empty sample %q", line)
		}
	}
	reg.RecordIngestion("sensor-b", "ssh", 10)
	reg.RecordIngestion("sensor-a", "ssh", 4)
	reg.RecordIngestion("sensor-a", "ssh", 3)
	reg.RecordIngestion("line\nquote\"slash\\", "http", 1)
	reg.RecordArtifactShipped("sensor-a", "success")
	reg.RecordArtifactShipped("sensor-a", "error")
	reg.SetQueueDepth(3)
	reg.SetQueueDepth(1)
	reg.RecordDedupLookup(true)
	reg.RecordDedupLookup(false)
	reg.ObserveDecompilation("tool", 500*time.Millisecond, nil)
	reg.ObserveDecompilation("tool", 2*time.Second, errors.New("failed"))
	reg.ObserveLLMRequest("provider", 7, 3, time.Second)
	reg.ObserveHTTPRequest("GET", "/healthz", http.StatusOK, 25*time.Millisecond)
	reg.RecordSensorHeartbeat("sensor-a", "eu", time.Unix(100, 0))
	reg.RecordSensorHeartbeat("sensor-a", "eu", time.Unix(200, 0))

	got := reg.exposition()
	for _, line := range []string{
		`crawler_ingestion_events_total{sensor="sensor-a",protocol="ssh"} 7`,
		`crawler_ingestion_events_total{sensor="line\nquote\"slash\\",protocol="http"} 1`,
		`crawler_artifacts_shipped_total{sensor="sensor-a",status="success"} 1`,
		`crawler_artifacts_shipped_total{sensor="sensor-a",status="error"} 1`,
		`crawler_analysis_queue_depth 1`,
		`crawler_dedup_lookups_total{result="hit"} 1`,
		`crawler_dedup_lookups_total{result="miss"} 1`,
		`crawler_decompilation_failures_total{tool="tool"} 1`,
		`crawler_decompilation_duration_seconds_bucket{le="0.25"} 0`,
		`crawler_decompilation_duration_seconds_bucket{le="0.5"} 1`,
		`crawler_decompilation_duration_seconds_bucket{le="+Inf"} 2`,
		`crawler_decompilation_duration_seconds_sum 2.5`,
		`crawler_decompilation_duration_seconds_count 2`,
		`crawler_llm_tokens_total{provider="provider",direction="input"} 7`,
		`crawler_llm_tokens_total{provider="provider",direction="output"} 3`,
		`crawler_llm_request_duration_seconds_count 1`,
		`crawler_http_requests_total{method="GET",route="/healthz",status="200"} 1`,
		`crawler_http_request_duration_seconds_bucket{route="/healthz",le="0.025"} 1`,
		`crawler_http_request_duration_seconds_sum{route="/healthz"} 0.025`,
		`crawler_sensor_last_heartbeat_timestamp_seconds{sensor="sensor-a",region="eu"} 200`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing sample %q", line)
		}
	}
	if strings.Index(got, `sensor="sensor-a",protocol="ssh"`) >= strings.Index(got, `sensor="sensor-b",protocol="ssh"`) || got != reg.exposition() {
		t.Fatal("exposition must order series deterministically")
	}
}

func TestRegistryConcurrent(t *testing.T) {
	var reg Registry
	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			for range 20 {
				reg.RecordHealthCheck()
				reg.RecordIngestion("sensor", "ssh", 1)
				reg.RecordArtifactShipped("sensor", "shipped")
				reg.SetQueueDepth(1)
				reg.RecordDedupLookup(false)
				reg.ObserveDecompilation("tool", time.Second, nil)
				reg.ObserveLLMRequest("provider", 1, 1, time.Second)
				reg.ObserveHTTPRequest("GET", "/", http.StatusOK, time.Second)
				reg.RecordSensorHeartbeat("sensor", "eu", time.Unix(1, 0))
				_ = reg.exposition()
			}
		}()
	}
	group.Wait()
	if !strings.Contains(reg.exposition(), "crawler_health_checks_total 160\n") {
		t.Fatal("lost concurrent health check records")
	}
}

func TestNewMetricsServer(t *testing.T) {
	server := NewMetricsServer("127.0.0.1:9091", nil)
	if server.Addr != "127.0.0.1:9091" || server.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("unexpected server configuration: %+v", server)
	}
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/healthz", "ok\n", http.StatusOK},
		{"GET", "/metrics", "crawler_health_checks_total 1\n", http.StatusOK},
		{"GET", "/missing", "", http.StatusNotFound},
		{"POST", "/metrics", "", http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		server.Handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.body) {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

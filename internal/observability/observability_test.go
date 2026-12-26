package observability

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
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

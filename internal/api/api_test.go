package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/storage"
)

func TestHandler(t *testing.T) {
	handler := NewHandler()
	for _, tt := range []struct {
		name, method, path string
		status             int
		body               string
	}{
		{"health without request body", http.MethodGet, "/healthz", http.StatusOK, "ok\n"},
		{"prometheus metrics", http.MethodGet, "/metrics", http.StatusOK, "crawler_health_checks_total 1\n"},
		{"wrong method", http.MethodPost, "/healthz", http.StatusMethodNotAllowed, ""},
		{"unknown route", http.MethodGet, "/invalid", http.StatusNotFound, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.status || !strings.HasSuffix(rec.Body.String(), tt.body) {
				t.Fatalf("got status %d and body %q; want status %d and body ending in %q", rec.Code, rec.Body.String(), tt.status, tt.body)
			}
		})
	}
}

func TestMetricsUseSharedRegistryAndRoutePatterns(t *testing.T) {
	reg := observability.NewRegistry()
	reg.RecordHealthCheck()
	handler := NewHandlerWithConfig(Config{Metrics: reg})
	get(handler, "/healthz", "", "")
	get(handler, "/v1/attacks/arbitrary-id/timeline", "", "")
	body := get(handler, "/metrics", "", "").Body.String()
	for _, want := range []string{
		"crawler_health_checks_total 2\n",
		`crawler_http_requests_total{method="GET",route="/v1/attacks/{id}/timeline",status="401"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	if strings.Contains(body, "arbitrary-id") {
		t.Error("metrics include a raw attack ID")
	}
}

func key(secret string, scopes ...string) APIKey {
	return APIKey{Hash: sha256.Sum256([]byte(secret)), Scopes: scopes}
}

func get(handler http.Handler, path, header, value string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if header != "" {
		req.Header.Set(header, value)
	}
	handler.ServeHTTP(rec, req)
	return rec
}

func TestQueries(t *testing.T) {
	h := NewHandlerWithConfig(Config{
		Store: storage.NewSampleMemoryStore(),
		Keys:  []APIKey{key("reader", "read"), key("raw", "read", "samples:raw"), key("no-read", "samples:raw")},
	})
	sha := strings.Repeat("a", 64)
	payload := "/v1/payloads/" + sha
	for _, tc := range []struct {
		name, path, header, secret string
		status                     int
		want, absent               string
	}{
		{"default list", "/v1/attacks", "Authorization", "Bearer reader", 200, `"total":3,"limit":50,"offset":0`, ""},
		{"all matching filters", "/v1/attacks?from=2000-01-01T00:00:00Z&to=9999-01-01T00:00:00Z&sensor=sensor-eu&region=eu-central&protocol=ssh&src_ip=192.0.2.10&asn=64496&mitre=T1110&limit=1&payload_sha256=" + sha, "X-API-Key", "reader", 200, `"total":1`, "demo-ssh-2"},
		{"offset past list", "/v1/attacks?offset=10", "X-API-Key", "reader", 200, `"attacks":[],"total":3`, ""},
		{"empty list", "/v1/attacks?region=unknown", "X-API-Key", "reader", 200, `"attacks":[],"total":0`, ""},
		{"timeline", "/v1/attacks/demo-ssh-1/timeline", "X-API-Key", "reader", 200, "demo login session", ""},
		{"missing timeline", "/v1/attacks/unknown/timeline", "X-API-Key", "reader", 404, "not found", ""},
		{"analysis", "/v1/attacks/demo-ssh-1/analysis", "X-API-Key", "reader", 200, sha, "raw_object_key"},
		{"missing analysis", "/v1/attacks/demo-ssh-2/analysis", "X-API-Key", "reader", 404, "not found", ""},
		{"payload", payload, "X-API-Key", "reader", 200, "demo-ssh-2", "raw_object_key"},
		{"raw not opted in", payload, "X-API-Key", "raw", 200, "demo-ssh-2", "raw_object_key"},
		{"raw allowed", payload + "?include_raw=true", "X-API-Key", "raw", 200, "demo/markers/", ""},
		{"raw forbidden", payload + "?include_raw=true", "X-API-Key", "reader", 403, "samples:raw scope required", "demo/markers/"},
		{"invalid raw", payload + "?include_raw=maybe", "X-API-Key", "raw", 400, "include_raw", ""},
		{"invalid hash", "/v1/payloads/g", "X-API-Key", "reader", 400, "hexadecimal", ""},
		{"missing payload", "/v1/payloads/" + strings.Repeat("b", 64), "X-API-Key", "reader", 404, "not found", ""},
		{"trends", "/v1/trends?bucket=6h", "X-API-Key", "reader", 200, `"value":"ssh","count":2`, ""},
		{"empty trends", "/v1/trends?to=2000-01-01T00:00:00Z&bucket=24h", "X-API-Key", "reader", 200, `"buckets":[]`, ""},
		{"invalid bucket", "/v1/trends?bucket=hourly", "X-API-Key", "reader", 400, "bucket", ""},
		{"missing auth", "/v1/attacks", "", "", 401, "missing or invalid", ""},
		{"invalid auth", "/v1/attacks", "Authorization", "Bearer missing", 401, "missing or invalid", ""},
		{"missing scope", "/v1/attacks", "X-API-Key", "no-read", 403, "read scope required", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := get(h, tc.path, tc.header, tc.secret)
			body := rec.Body.String()
			if rec.Code != tc.status || !json.Valid(rec.Body.Bytes()) || rec.Header().Get("Content-Type") != "application/json" ||
				!strings.Contains(body, tc.want) || (tc.absent != "" && strings.Contains(body, tc.absent)) {
				t.Fatalf("got %d %s: %s", rec.Code, rec.Header().Get("Content-Type"), body)
			}
		})
	}
	for _, query := range []string{
		"from=yesterday", "to=", "from=2026-01-01T00:00:00Z&to=2025-01-01T00:00:00Z",
		"src_ip=invalid", "asn=4294967296", "payload_sha256=bad", "limit=501", "limit=0", "offset=-1", "offset=%20",
	} {
		t.Run(query, func(t *testing.T) {
			rec := get(h, "/v1/attacks?"+query, "X-API-Key", "reader")
			if rec.Code != 400 || !json.Valid(rec.Body.Bytes()) {
				t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAPIKeyWithAuthorizationHeader(t *testing.T) {
	h := NewHandlerWithConfig(Config{Keys: []APIKey{
		key("reader", "read"), key("restricted", "samples:raw"),
	}})
	for _, tc := range []struct {
		name, authorization, apiKey string
		status                      int
	}{
		{"other scheme", "Basic proxy", "reader", http.StatusOK},
		{"unrelated bearer", "Bearer proxy", "reader", http.StatusOK},
		{"malformed bearer", "Bearer", "reader", http.StatusOK},
		{"both valid, bearer takes precedence", "Bearer restricted", "reader", http.StatusForbidden},
		{"valid bearer", "Bearer reader", "invalid", http.StatusOK},
		{"both invalid", "Bearer proxy", "invalid", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/v1/attacks", nil)
			req.Header.Set("Authorization", tc.authorization)
			req.Header.Set("X-API-Key", tc.apiKey)
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("got %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
		})
	}
}

func TestRateLimit(t *testing.T) {
	now := time.Unix(1000, 0)
	limited := key("limited", "read")
	limited.RateLimitRPM = 2
	h := NewHandlerWithConfig(Config{
		Keys: []APIKey{limited, key("other", "read")}, RateLimitRPM: 3,
		Now: func() time.Time { return now },
	})
	for _, tc := range []struct {
		advance                                time.Duration
		secret, limit, remaining, reset, retry string
		status                                 int
	}{
		{0, "limited", "2", "1", "1030", "", 200},
		{0, "limited", "2", "0", "1060", "", 200},
		{0, "limited", "2", "0", "1060", "30", 429},
		{0, "other", "3", "2", "1020", "", 200},
		{15 * time.Second, "limited", "2", "0", "1060", "15", 429},
		{15 * time.Second, "limited", "2", "0", "1090", "", 200},
	} {
		now = now.Add(tc.advance)
		rec := get(h, "/v1/attacks", "X-API-Key", tc.secret)
		header := rec.Header()
		if rec.Code != tc.status || header.Get("X-RateLimit-Limit") != tc.limit ||
			header.Get("X-RateLimit-Remaining") != tc.remaining ||
			header.Get("X-RateLimit-Reset") != tc.reset || header.Get("Retry-After") != tc.retry {
			t.Fatalf("at %v, got %d %v: %s", now, rec.Code, header, rec.Body.String())
		}
	}
}

type unavailableStore struct{ storage.Store }

func (unavailableStore) ListAttacks(context.Context, storage.AttackFilter) ([]storage.Attack, int, error) {
	return nil, 0, errors.New("private detail")
}

func TestStorageFailure(t *testing.T) {
	h := NewHandlerWithConfig(Config{
		Store: unavailableStore{}, Keys: []APIKey{key("reader", "read")},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	rec := get(h, "/v1/attacks", "X-API-Key", "reader")
	if rec.Code != 500 || rec.Body.String() != "{\"error\":\"query failed\"}\n" {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestServedOpenAPI(t *testing.T) {
	rec := get(NewHandler(), "/openapi.yaml", "", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/yaml" ||
		rec.Body.String() != string(openAPI) {
		t.Fatalf("unexpected OpenAPI response: %d %v", rec.Code, rec.Header())
	}
	for _, entry := range []string{"openapi: \"3.1.0\"", "/healthz", "/metrics", "/openapi.yaml", "/v1/attacks",
		"/v1/attacks/{id}/timeline", "/v1/attacks/{id}/analysis", "/v1/payloads/{sha256}", "/v1/trends"} {
		if !strings.Contains(rec.Body.String(), entry) {
			t.Errorf("missing %s from OpenAPI document", entry)
		}
	}
}

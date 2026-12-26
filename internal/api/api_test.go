package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

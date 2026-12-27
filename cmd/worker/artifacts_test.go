package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/shipper"
)

func TestArtifactLoader(t *testing.T) {
	key := bytes.Repeat([]byte{2}, 32)
	t.Setenv("CRAWLER_SHIPPER_KEY_HEX", "")
	t.Setenv("CRAWLER_S3_ACCESS_KEY", "")
	t.Setenv("CRAWLER_S3_SECRET_KEY", "")
	credentials := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", credentials)
	for name, val := range map[string]string{"shipper-key": hex.EncodeToString(key), "s3-access-key": "test-access", "s3-secret-key": "test-secret"} {
		if err := os.WriteFile(filepath.Join(credentials, name), []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw := []byte("synthetic sample")
	sum := shipper.PayloadDigest(raw)
	digest := hex.EncodeToString(sum[:])
	sealed, err := shipper.EncryptPayload(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := shipper.EncryptPayload(key, []byte("wrong contents"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, wantName, wantErr string
		local, retries          bool
		status                  int
		body                    []byte
	}{
		{name: "local wins", local: true, wantName: "local.bin"},
		{name: "S3 fallback", status: http.StatusOK, body: sealed, wantName: "sample.bin"},
		{name: "shipper race", status: http.StatusOK, body: sealed, wantName: "sample.bin", retries: true},
		{name: "missing", status: http.StatusNotFound},
		{name: "denied", status: http.StatusForbidden, wantErr: "status 403"},
		{name: "bad digest", status: http.StatusOK, body: wrong, wantErr: "SHA-256 does not match"},
		{name: "bad encryption", status: http.StatusOK, body: []byte("invalid"), wantErr: "shorter than nonce"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != "/artifacts/"+shipper.ObjectKeyForDigest("custom", key, digest) ||
					!strings.Contains(r.Header.Get("Authorization"), "Credential=test-access/") {
					t.Errorf("unexpected S3 request: %s %s", r.Method, r.URL.Path)
				}
				if tc.retries && n == 1 {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("X-Amz-Meta-Encrypted", "aes-256-gcm")
				w.Header().Set("X-Amz-Meta-Original-Name", "sample.bin")
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer server.Close()
			dir := t.TempDir()
			if tc.local {
				if err := os.WriteFile(filepath.Join(dir, "local.bin"), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			wait := time.Duration(0)
			if tc.retries {
				wait = time.Second
			}
			loader, err := newArtifactLoader(options{artifacts: dir, s3Prefix: "custom", s3: shipper.S3Options{
				Endpoint: server.URL, Bucket: "artifacts",
			}}, server.Client(), wait, time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			name, got, err := loader.Load(context.Background(), digest)
			switch {
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want %q, got %v", tc.wantErr, err)
				}
			case tc.status == http.StatusNotFound:
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected not found, got %v", err)
				}
			default:
				if err != nil || name != tc.wantName || !bytes.Equal(got, raw) {
					t.Fatalf("load got %q %q %v", name, got, err)
				}
			}
			wantCalls := int32(1)
			if tc.local {
				wantCalls = 0
			}
			if tc.retries {
				wantCalls = 2
			}
			if calls.Load() != wantCalls {
				t.Fatalf("calls=%d want %d", calls.Load(), wantCalls)
			}
		})
	}
}

func TestArtifactLoaderDisabledOrIncomplete(t *testing.T) {
	loader, err := newArtifactLoader(options{}, nil, 0, 0)
	if err != nil || loader != nil {
		t.Fatalf("empty configuration: %T, %v", loader, err)
	}
	_, err = newArtifactLoader(options{s3: shipper.S3Options{Bucket: "artifacts"}}, nil, 0, 0)
	if err == nil {
		t.Fatal("incomplete S3 configuration accepted")
	}
}

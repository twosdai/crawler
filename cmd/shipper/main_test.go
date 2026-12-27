package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/shipper"
)

func TestScanBatchSettlesFilesBeforeShipping(t *testing.T) {
	const settleAge = time.Millisecond
	spool := t.TempDir()
	store, err := shipper.NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := shipper.New(shipper.Config{SpoolDir: spool, SettleAge: settleAge}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scanBatch(ctx, sh, settleAge); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled batch: %v", err)
	}
	if err := os.WriteFile(filepath.Join(spool, "sample.bin"), []byte("complete"), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := scanBatch(context.Background(), sh, settleAge)
	if err != nil || len(records) != 1 {
		t.Fatalf("settled batch: %d records, %v", len(records), err)
	}
}

func TestOpenStoreUploadsEncryptedArtifact(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	t.Setenv("CRAWLER_SHIPPER_KEY_HEX", hex.EncodeToString(key))
	t.Setenv("CRAWLER_S3_ACCESS_KEY", "test-access")
	t.Setenv("CRAWLER_S3_SECRET_KEY", "test-secret")
	spool := t.TempDir()
	raw := []byte("synthetic captured payload")
	if err := os.WriteFile(filepath.Join(spool, "sample.bin"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := shipper.PayloadDigest(raw)
	wantPath := "/crawler-artifacts/" + shipper.ObjectKeyForDigest("crawler", key, hex.EncodeToString(digest[:]))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wantPath || !strings.Contains(r.Header.Get("Authorization"), "Credential=test-access/") ||
			!strings.Contains(r.Header.Get("Authorization"), "/fsn1/s3/aws4_request") {
			t.Errorf("unsigned request, wrong region, or unexpected path: %s", r.URL.Path)
		}
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			ciphertext, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read upload: %v", err)
			}
			plain, err := shipper.DecryptPayload(key, ciphertext)
			if err != nil || !bytes.Equal(plain, raw) || r.Header.Get("X-Amz-Meta-Encrypted") != "aes-256-gcm" {
				t.Errorf("upload is not the expected encrypted artifact: %v", err)
			}
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer server.Close()
	flags := flag.NewFlagSet("shipper", flag.ContinueOnError)
	var opts shipper.S3Options
	opts.BindFlags(flags)
	if err := flags.Parse([]string{"-s3-endpoint", server.URL, "-s3-bucket", "crawler-artifacts", "-s3-region", "fsn1"}); err != nil {
		t.Fatal(err)
	}
	store, selectedKey, err := openStore("", "", opts, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := shipper.New(shipper.Config{SpoolDir: spool, Prefix: "crawler", EncryptionKey: selectedKey}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sh.ScanOnce(context.Background())
	if err != nil || len(got) != 1 || !got[0].Encrypted || got[0].Deleted {
		t.Fatalf("scan result: %+v, %v", got, err)
	}
}

func TestOpenStoreSelection(t *testing.T) {
	t.Setenv("CRAWLER_SHIPPER_KEY_HEX", "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	validS3 := shipper.S3Options{Endpoint: "https://example.invalid", Bucket: "artifacts"}
	localDir := t.TempDir()
	for _, tc := range []struct {
		name, dest, wantErr string
		s3                  shipper.S3Options
	}{
		{name: "local", dest: localDir},
		{name: "neither", wantErr: "exactly one"},
		{name: "both", dest: localDir, s3: validS3, wantErr: "exactly one"},
		{name: "missing key", s3: validS3, wantErr: "requires CRAWLER_SHIPPER_KEY_HEX"},
		{name: "plaintext endpoint", s3: shipper.S3Options{Endpoint: "http://example.invalid"}, wantErr: "HTTPS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _, err := openStore(tc.dest, "", tc.s3, nil)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
			} else if _, ok := store.(*shipper.LocalStore); err != nil || !ok {
				t.Fatalf("want local store, got %T / %v", store, err)
			}
		})
	}
}

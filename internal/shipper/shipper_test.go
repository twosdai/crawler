package shipper

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/observability"
)

func TestConfigValidate(t *testing.T) {
	for _, tt := range []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"valid minimal", Config{SpoolDir: "/var/spool/crawler"}, false},
		{"empty dir", Config{SpoolDir: ""}, true},
		{"whitespace dir", Config{SpoolDir: " \t"}, true},
		{"valid 32-byte key", Config{SpoolDir: "/var/spool/crawler", EncryptionKey: make([]byte, 32)}, false},
		{"short encryption key", Config{SpoolDir: "/var/spool/crawler", EncryptionKey: make([]byte, 16)}, true},
		{"negative max file size", Config{SpoolDir: "/var/spool/crawler", MaxFileSizeBytes: -1}, true},
		{"negative settle age", Config{SpoolDir: "/var/spool/crawler", SettleAge: -time.Second}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("Validate() returned %v; want error: %t", err, tt.wantErr)
			}
		})
	}
}

type brokenStore struct{ ObjectStore }

func (brokenStore) Exists(context.Context, string) (bool, error) {
	return false, errors.New("store unavailable")
}

func TestShipperMetrics(t *testing.T) {
	dir := t.TempDir()
	reg := observability.NewRegistry()
	cfg := Config{SpoolDir: dir, SensorID: "source", Region: "local", Metrics: reg}
	ctx := context.Background()
	sh, err := New(cfg, newMemoryStore(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if records, err := sh.ScanOnce(ctx); err != nil || len(records) != 0 {
		t.Fatalf("empty scan: %d records, %v", len(records), err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample"), []byte("synthetic marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sh.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}
	sh, err = New(cfg, brokenStore{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sh.ScanOnce(ctx); err == nil {
		t.Fatal("expected store failure")
	}
	rec := httptest.NewRecorder()
	reg.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`crawler_artifacts_shipped_total{sensor="source",status="ok"} 1`,
		`crawler_artifacts_shipped_total{sensor="source",status="error"} 1`,
		`crawler_sensor_last_heartbeat_timestamp_seconds{sensor="source",region="local"}`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestPayloadDigest(t *testing.T) {
	for _, tt := range []struct{ payload, digest string }{
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	} {
		got := PayloadDigest([]byte(tt.payload))
		if hex.EncodeToString(got[:]) != tt.digest {
			t.Errorf("PayloadDigest(%q) = %x, want %s", tt.payload, got, tt.digest)
		}
	}
}

func TestEncryptDecryptPayload(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	plaintext := []byte("#!/bin/sh\necho harmless-fixture\n")

	ct1, err := EncryptPayload(key, plaintext)
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	ct2, err := EncryptPayload(key, plaintext)
	if err != nil {
		t.Fatalf("EncryptPayload second call: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("two encryptions of identical plaintext should use distinct nonces")
	}

	got, err := DecryptPayload(key, ct1)
	if err != nil {
		t.Fatalf("DecryptPayload: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted mismatch: got %q, want %q", got, plaintext)
	}

	wrongKey := bytes.Repeat([]byte{0x24}, 32)
	if _, err := DecryptPayload(wrongKey, ct1); err == nil {
		t.Fatal("DecryptPayload with wrong key should fail")
	}
}

type memoryStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	meta    map[string]ObjectMetadata
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		objects: make(map[string][]byte),
		meta:    make(map[string]ObjectMetadata),
	}
}

func (m *memoryStore) Exists(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.objects[key]
	return ok, nil
}

func (m *memoryStore) Put(_ context.Context, key string, data []byte, meta ObjectMetadata) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	m.objects[key] = cp
	m.meta[key] = meta
	return nil
}

func TestShipperWaitsForStableSpoolFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "upload")
	store := newMemoryStore()
	const settle = 15 * time.Second
	sh, err := New(Config{SpoolDir: dir, SettleAge: settle}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	sh.now = func() time.Time { return now }
	write := func(content string, modTime time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(want int) []ArtifactRecord {
		t.Helper()
		records, err := sh.ScanOnce(context.Background())
		if err != nil || len(records) != want {
			t.Fatalf("ScanOnce returned %d records, %v; want %d records, no error", len(records), err, want)
		}
		if want == 0 && len(store.objects) != 0 {
			t.Fatal("unsettled upload reached the store")
		}
		return records
	}

	scan(0)
	write("part", now)
	scan(0)
	now = now.Add(5 * time.Second)
	scan(0)
	write("partial", now.Add(-settle))
	scan(0)
	now = now.Add(settle)
	write("payload", now.Add(3*time.Second))
	scan(0)
	now = now.Add(settle)
	scan(0)
	now = now.Add(3 * time.Second)
	record := scan(1)[0]
	if got := string(store.objects[record.ObjectKey]); got != "payload" || record.Deduplicated {
		t.Fatalf("first upload = %q, deduplicated=%v", got, record.Deduplicated)
	}
	if record := scan(1)[0]; !record.Deduplicated || len(store.objects) != 1 {
		t.Fatal("unchanged payload uploaded twice")
	}
}

func TestShipperScanOnceEncryptsDedupsAndDeletes(t *testing.T) {
	spoolDir := t.TempDir()
	key := bytes.Repeat([]byte{0x7a}, 32)

	payload := []byte("benign-payload-content")
	if err := os.WriteFile(filepath.Join(spoolDir, "sample1.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "sample2.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	// Hidden and temporary files must be ignored.
	if err := os.WriteFile(filepath.Join(spoolDir, ".hidden"), []byte("ignore"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "inprogress.tmp"), []byte("ignore"), 0o600); err != nil {
		t.Fatal(err)
	}

	store := newMemoryStore()
	s, err := New(Config{
		SpoolDir:          spoolDir,
		SensorID:          "eu-fsn1",
		Prefix:            "crawler",
		EncryptionKey:     key,
		DeleteAfterUpload: true,
	}, store, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	records, err := s.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("ScanOnce: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
	if records[0].Deduplicated {
		t.Error("first artifact should not be marked deduplicated")
	}
	if !records[1].Deduplicated {
		t.Error("second identical artifact should be deduplicated")
	}
	if !records[0].Encrypted || !records[0].Deleted {
		t.Errorf("expected encrypted=true deleted=true, got %+v", records[0])
	}

	// Verify stored object decrypts back to the original payload.
	ciphertext, ok := store.objects[records[0].ObjectKey]
	if !ok {
		t.Fatalf("missing object at key %q", records[0].ObjectKey)
	}
	plaintext, err := DecryptPayload(key, ciphertext)
	if err != nil {
		t.Fatalf("DecryptPayload: %v", err)
	}
	if !bytes.Equal(plaintext, payload) {
		t.Fatalf("decrypted content mismatch: got %q, want %q", plaintext, payload)
	}

	// Verify shipped files were deleted while hidden/tmp files remain.
	if _, err := os.Stat(filepath.Join(spoolDir, "sample1.bin")); !os.IsNotExist(err) {
		t.Error("sample1.bin should have been deleted")
	}
	if _, err := os.Stat(filepath.Join(spoolDir, "inprogress.tmp")); err != nil {
		t.Error("inprogress.tmp should not have been deleted")
	}

	// Rotating the encryption key must upload a new object readable under the new key.
	rotatedKey := bytes.Repeat([]byte{0x99}, 32)
	if err := os.WriteFile(filepath.Join(spoolDir, "sample3.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sRotated, err := New(Config{
		SpoolDir:          spoolDir,
		SensorID:          "eu-fsn1",
		Prefix:            "crawler",
		EncryptionKey:     rotatedKey,
		DeleteAfterUpload: true,
	}, store, nil)
	if err != nil {
		t.Fatalf("New rotated: %v", err)
	}
	rotRecords, err := sRotated.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("ScanOnce rotated: %v", err)
	}
	if len(rotRecords) != 1 || rotRecords[0].Deduplicated {
		t.Fatalf("expected rotated-key upload to not dedup against old key, got %+v", rotRecords)
	}
	if gotPlain, err := DecryptPayload(rotatedKey, store.objects[rotRecords[0].ObjectKey]); err != nil || !bytes.Equal(gotPlain, payload) {
		t.Fatalf("rotated object failed decryption: err=%v", err)
	}
}

func TestLocalStoreRoundTrip(t *testing.T) {
	spoolDir := t.TempDir()
	destDir := t.TempDir()

	payload := []byte("local-store-fixture")
	if err := os.WriteFile(filepath.Join(spoolDir, "drop.sh"), payload, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := NewLocalStore(destDir)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	s, err := New(Config{
		SpoolDir: spoolDir,
		SensorID: "us-ash",
	}, store, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	records, err := s.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("ScanOnce: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}

	objPath := filepath.Join(destDir, filepath.FromSlash(records[0].ObjectKey))
	gotBytes, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatalf("read stored object: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("stored bytes mismatch: got %q, want %q", gotBytes, payload)
	}

	metaBytes, err := os.ReadFile(objPath + ".meta.json")
	if err != nil {
		t.Fatalf("read metadata sidecar: %v", err)
	}
	var meta ObjectMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatalf("unmarshal metadata: %v", err)
	}
	if meta.SensorID != "us-ash" || meta.SHA256 != records[0].SHA256 {
		t.Errorf("unexpected metadata: %+v", meta)
	}

	// Removing metadata sidecar must cause Exists to return false (incomplete upload).
	if err := os.Remove(objPath + ".meta.json"); err != nil {
		t.Fatal(err)
	}
	exists, err := store.Exists(context.Background(), records[0].ObjectKey)
	if err != nil || exists {
		t.Fatalf("Exists without sidecar = (%v, %v), want (false, nil)", exists, err)
	}
}

func TestS3HTTPStoreSigV4(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)
	var lastAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		lastAuth = r.Header.Get("Authorization")
		switch r.Method {
		case http.MethodHead:
			if _, ok := objects[r.URL.Path]; ok {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = body
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	store, err := NewS3HTTPStore(S3Config{
		Endpoint:  srv.URL,
		Region:    "fsn1",
		Bucket:    "crawler-artifacts",
		AccessKey: "test-access",
		SecretKey: "test-secret",
		Client:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewS3HTTPStore: %v", err)
	}

	ctx := context.Background()
	key := "artifacts/ab/cd/abcd.enc"
	exists, err := store.Exists(ctx, key)
	if err != nil || exists {
		t.Fatalf("Exists before put = (%v, %v), want (false, nil)", exists, err)
	}
	if err := store.Put(ctx, key, []byte("encrypted-bytes"), ObjectMetadata{
		SHA256:       "abcd",
		SensorID:     "eu-hel1",
		OriginalName: "sample.elf",
		Encrypted:    true,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if !strings.HasPrefix(lastAuth, "AWS4-HMAC-SHA256 Credential=test-access/") {
		t.Errorf("unexpected Authorization header: %q", lastAuth)
	}
	exists, err = store.Exists(ctx, key)
	if err != nil || !exists {
		t.Fatalf("Exists after put = (%v, %v), want (true, nil)", exists, err)
	}
}

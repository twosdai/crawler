package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/shipper"
)

const fixture = `{"eventid":"cowrie.session.connect","session":"test-session","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.10","dst_port":22,"protocol":"ssh"}
{"eventid":"cowrie.session.closed","session":"test-session","timestamp":"2026-12-26T18:00:01Z"}
`

func TestScanShipperSpool(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "plaintext"
		var key []byte
		if encrypted {
			name = "encrypted"
			key = bytes.Repeat([]byte{0x41}, 32)
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			source, dest := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(source, "sessions.jsonl"), []byte(fixture), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(source, "ignore.txt"), []byte("not Cowrie JSON"), 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := shipper.NewLocalStore(dest)
			if err != nil {
				t.Fatal(err)
			}
			sh, err := shipper.New(shipper.Config{SpoolDir: source, SensorID: "sensor-a", EncryptionKey: key}, store, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sh.ScanOnce(ctx); err != nil {
				t.Fatal(err)
			}
			reader, q := newTestReader(t, options{spoolDir: dest, region: "test-region"})
			if encrypted {
				if err := reader.scan(ctx); err == nil || q.Len() != 0 {
					t.Fatalf("read encrypted object without key: jobs=%d err=%v", q.Len(), err)
				}
			}
			reader.key = key
			for range 2 {
				if err := reader.scan(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if q.Len() != 1 {
				t.Fatalf("wanted one queued job after two scans, got %d", q.Len())
			}
			job, err := q.Dequeue(ctx)
			if err != nil || job.SensorID != "sensor-a" || job.Region != "test-region" || len(job.Events) != 2 {
				t.Fatalf("unexpected job: %+v, %v", job, err)
			}
			rec := httptest.NewRecorder()
			reader.metrics.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			for _, want := range []string{
				`crawler_ingestion_events_total{sensor="sensor-a",protocol="ssh"} 2`,
				`crawler_sensor_last_heartbeat_timestamp_seconds{sensor="sensor-a",region="test-region"}`,
			} {
				if !strings.Contains(rec.Body.String(), want) {
					t.Errorf("metrics missing %q", want)
				}
			}
		})
	}
}

func TestScanDirectCowrie(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	reader, q := newTestReader(t, options{cowrie: path, sensor: "override"})
	ctx := context.Background()
	if err := reader.scan(ctx); err == nil {
		t.Fatal("accepted missing file")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 0 {
		t.Fatalf("empty file: jobs=%d err=%v", q.Len(), err)
	}

	reader, q = newTestReader(t, options{cowrie: path, sensor: "override"})
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 1 {
		t.Fatalf("direct input: jobs=%d err=%v", q.Len(), err)
	}
	job, err := q.Dequeue(ctx)
	if err != nil || job.SensorID != "override" {
		t.Fatalf("unexpected job sensor: %q, %v", job.SensorID, err)
	}
}

func TestScanSpoolInModificationOrder(t *testing.T) {
	dir := t.TempDir()
	reader, q := newTestReader(t, options{spoolDir: dir})
	ctx := context.Background()
	if err := reader.scan(ctx); err != nil || q.Len() != 0 {
		t.Fatalf("empty spool: jobs=%d err=%v", q.Len(), err)
	}
	connect, closed, _ := strings.Cut(fixture, "\n")
	now := time.Now()
	for _, file := range []struct {
		name, contents string
		mtime          time.Time
	}{
		{"z.jsonl", connect, now.Add(-time.Hour)},
		{"a.jsonl", `{"eventid":"cowrie.command.input","session":"test-session","timestamp":"2026-12-26T18:00:00Z","input":"hello"}`, now},
		{"b.jsonl", closed, now},
	} {
		path := filepath.Join(dir, file.name)
		if err := os.WriteFile(path, []byte(file.contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, file.mtime, file.mtime); err != nil {
			t.Fatal(err)
		}
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 1 {
		t.Fatalf("sorted scan: jobs=%d err=%v", q.Len(), err)
	}
	job, err := q.Dequeue(ctx)
	if err != nil || len(job.Events) != 3 || job.Events[0].EventID != "cowrie.session.connect" ||
		job.Events[1].Input != "hello" || job.Events[2].EventID != "cowrie.session.closed" {
		t.Fatalf("ordered events: %+v, %v", job.Events, err)
	}
}

func TestScanDirectCowrieFollowsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	reader, q := newTestReader(t, options{cowrie: path})
	ctx := context.Background()
	scan := func(want int) {
		t.Helper()
		if err := reader.scan(ctx); err != nil || q.Len() != want {
			t.Fatalf("jobs=%d, want %d; err=%v", q.Len(), want, err)
		}
	}
	write := func(data string, appendData bool) {
		t.Helper()
		flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if appendData {
			flags = os.O_WRONLY | os.O_APPEND
		}
		f, err := os.OpenFile(path, flags, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(data); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	connect, closed, _ := strings.Cut(fixture, "\n")
	write(connect+"\n"+closed[:10], false)
	scan(0)
	write(strings.TrimSuffix(closed[10:], "\n"), true)
	scan(0)
	write("\n", true)
	scan(1)
	scan(1)
	job, err := q.Dequeue(ctx)
	if err != nil || len(job.Events) != 2 {
		t.Fatalf("appended session: %+v, %v", job, err)
	}

	write(fixture+fixture, true)
	scan(2)
	write(fixture, false)
	scan(3)
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	write(fixture, false)
	scan(4)
}

func newTestReader(t *testing.T, opts options) (*spoolReader, *pipeline.MemoryJobQueue) {
	t.Helper()
	q := pipeline.NewMemoryJobQueue(8)
	sz, err := pipeline.NewSessionizer(q, pipeline.SessionizerConfig{Region: opts.region})
	if err != nil {
		t.Fatal(err)
	}
	return &spoolReader{
		opts: opts, sessionizer: sz, metrics: observability.NewRegistry(),
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)), seen: make(map[string]struct{}),
	}, q
}

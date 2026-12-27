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

func TestScanErrorMetric(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	reader, _ := newTestReader(t, options{cowrie: path, once: true})
	checkCount := func(want string) {
		t.Helper()
		rec := httptest.NewRecorder()
		reader.metrics.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		if !strings.Contains(rec.Body.String(), "\ncrawler_sessionizer_scan_errors_total "+want+"\n") {
			t.Fatalf("missing scan error count %s", want)
		}
	}
	checkCount("0")
	if err := reader.scan(context.Background()); err == nil {
		t.Fatal("missing input did not fail the scan")
	}
	checkCount("1")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_ = reader.scan(canceled)
	checkCount("1")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkCount("1")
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

func TestForwardedCowrieLabels(t *testing.T) {
	for _, override := range []string{"", "override"} {
		t.Run("region="+override, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cowrie.jsonl")
			reader, q := newTestReader(t, options{cowrie: path, region: override})
			data := strings.ReplaceAll(fixture, `"session":"test-session"`, `"session":"test-session","sensor":"eu-hel1","region":"hel1"`)
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := reader.scan(ctx); err != nil {
				t.Fatal(err)
			}
			job, err := q.Dequeue(ctx)
			want := "hel1"
			if override != "" {
				want = override
			}
			if err != nil || job.SensorID != "eu-hel1" || job.Region != want {
				t.Fatalf("forwarded job labels: %+v, %v", job, err)
			}
		})
	}
}

func TestScanDirectCowrieDrainsRotatedInodeBeforeSwitching(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cowrie.jsonl")
	reader, q := newTestReader(t, options{cowrie: path})
	defer func() { _ = reader.Close() }()
	ctx := context.Background()

	connect1 := `{"eventid":"cowrie.session.connect","session":"sess-before-rot","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.10","dst_port":22,"protocol":"ssh"}` + "\n"
	closed1 := `{"eventid":"cowrie.session.closed","session":"sess-before-rot","timestamp":"2026-12-26T18:00:05Z"}` + "\n"
	session2 := `{"eventid":"cowrie.session.connect","session":"sess-after-rot","timestamp":"2026-12-26T18:01:00Z","src_ip":"192.0.2.11","dst_port":22,"protocol":"ssh"}` + "\n" +
		`{"eventid":"cowrie.session.closed","session":"sess-after-rot","timestamp":"2026-12-26T18:01:02Z"}` + "\n"

	// 1. Cowrie writes connect1 to inode A.
	if err := os.WriteFile(path, []byte(connect1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 0 {
		t.Fatalf("after connect1: jobs=%d err=%v", q.Len(), err)
	}

	// 2. Cowrie appends closed1 to inode A, then logrotate renames cowrie.jsonl -> cowrie.jsonl.1
	//    and creates a new cowrie.jsonl (inode B) with session2 before the next scan.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(closed1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	// Scan during rotation gap (before new file is created) should drain inode A without error.
	if err := reader.scan(ctx); err != nil || q.Len() != 1 {
		t.Fatalf("during rotation gap: jobs=%d err=%v", q.Len(), err)
	}
	job1, err := q.Dequeue(ctx)
	if err != nil || job1.SessionID != "sess-before-rot" || len(job1.Events) != 2 {
		t.Fatalf("drained rotated inode job: %+v, %v", job1, err)
	}

	// Now Cowrie creates the new file (inode B) and writes session2.
	if err := os.WriteFile(path, []byte(session2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 1 {
		t.Fatalf("after new inode created: jobs=%d err=%v", q.Len(), err)
	}
	job2, err := q.Dequeue(ctx)
	if err != nil || job2.SessionID != "sess-after-rot" || len(job2.Events) != 2 {
		t.Fatalf("new inode job: %+v, %v", job2, err)
	}

	// Also test atomic rotation where both tail write to old inode AND new inode exist at scan time.
	connect3 := `{"eventid":"cowrie.session.connect","session":"sess-rot-3","timestamp":"2026-12-26T18:02:00Z","src_ip":"192.0.2.12","dst_port":22,"protocol":"ssh"}` + "\n"
	closed3 := `{"eventid":"cowrie.session.closed","session":"sess-rot-3","timestamp":"2026-12-26T18:02:05Z"}` + "\n"
	session4 := `{"eventid":"cowrie.session.connect","session":"sess-rot-4","timestamp":"2026-12-26T18:03:00Z","src_ip":"192.0.2.13","dst_port":22,"protocol":"ssh"}` + "\n" +
		`{"eventid":"cowrie.session.closed","session":"sess-rot-4","timestamp":"2026-12-26T18:03:02Z"}` + "\n"

	f2, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f2.WriteString(connect3); err != nil {
		_ = f2.Close()
		t.Fatal(err)
	}
	if err := f2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 0 {
		t.Fatalf("after connect3: jobs=%d err=%v", q.Len(), err)
	}
	f3, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f3.WriteString(closed3); err != nil {
		_ = f3.Close()
		t.Fatal(err)
	}
	if err := f3.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".2"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(session4), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 2 {
		t.Fatalf("after atomic rotation: jobs=%d want 2, err=%v", q.Len(), err)
	}
}

func TestScanDirectCowrieRotatesPastTruncatedTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cowrie.json")
	reader, q := newTestReader(t, options{cowrie: path})
	ctx := context.Background()

	session1 := `{"eventid":"cowrie.session.connect","session":"trunc-1","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.30","dst_port":22,"protocol":"ssh"}` + "\n" +
		`{"eventid":"cowrie.session.closed","session":"trunc-1","timestamp":"2026-12-26T18:00:05Z"}` + "\n" +
		`{"eventid":"cowrie.session.connect","session":"trunc-cut"` // truncated mid-record, no newline
	session2 := `{"eventid":"cowrie.session.connect","session":"trunc-2","timestamp":"2026-12-26T18:01:00Z","src_ip":"192.0.2.31","dst_port":22,"protocol":"ssh"}` + "\n" +
		`{"eventid":"cowrie.session.closed","session":"trunc-2","timestamp":"2026-12-26T18:01:05Z"}` + "\n"

	if err := os.WriteFile(path, []byte(session1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 1 {
		t.Fatalf("initial scan: jobs=%d want 1, err=%v", q.Len(), err)
	}

	// Rotate away the file with the truncated tail and create a new active log.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(session2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 2 {
		t.Fatalf("scan after rotation past truncated tail: jobs=%d want 2, err=%v", q.Len(), err)
	}
}

func TestScanSpoolDirFollowsInodeRotation(t *testing.T) {
	dir := t.TempDir()
	reader, q := newTestReader(t, options{spoolDir: dir})
	ctx := context.Background()

	active := filepath.Join(dir, "cowrie.jsonl")
	rotated := filepath.Join(dir, "cowrie.1.jsonl")
	connect1 := `{"eventid":"cowrie.session.connect","session":"spool-rot-1","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.20","dst_port":22,"protocol":"ssh"}` + "\n"
	closed1 := `{"eventid":"cowrie.session.closed","session":"spool-rot-1","timestamp":"2026-12-26T18:00:05Z"}` + "\n"
	session2 := `{"eventid":"cowrie.session.connect","session":"spool-rot-2","timestamp":"2026-12-26T18:01:00Z","src_ip":"192.0.2.21","dst_port":22,"protocol":"ssh"}` + "\n" +
		`{"eventid":"cowrie.session.closed","session":"spool-rot-2","timestamp":"2026-12-26T18:01:02Z"}` + "\n"

	if err := os.WriteFile(active, []byte(connect1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 0 {
		t.Fatalf("initial spool scan: jobs=%d err=%v", q.Len(), err)
	}

	// Append closed1 to inode A, rotate cowrie.jsonl -> cowrie.1.jsonl, create new cowrie.jsonl (inode B).
	f, err := os.OpenFile(active, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(closed1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(active, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, []byte(session2), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := reader.scan(ctx); err != nil || q.Len() != 2 {
		t.Fatalf("post-rotation spool scan: jobs=%d want 2, err=%v", q.Len(), err)
	}
	// A subsequent scan with no new writes must not re-ingest either file.
	if err := reader.scan(ctx); err != nil || q.Len() != 2 {
		t.Fatalf("idempotent spool scan: jobs=%d want 2, err=%v", q.Len(), err)
	}
	// Check that spool-rot-1 has exactly 2 events (connect1 was not re-read after rename).
	got := map[string]int{}
	for range 2 {
		job, err := q.Dequeue(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got[job.SessionID] = len(job.Events)
	}
	if got["spool-rot-1"] != 2 || got["spool-rot-2"] != 2 {
		t.Fatalf("unexpected event counts after spool rotation: %v", got)
	}
}

func TestScanSpoolDirDetectsRecycledInode(t *testing.T) {
	dir := t.TempDir()
	reader, q := newTestReader(t, options{spoolDir: dir})
	ctx := context.Background()

	path := filepath.Join(dir, "cowrie.jsonl")
	session1 := `{"eventid":"cowrie.session.connect","session":"recycled-1","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.40","dst_port":22,"protocol":"ssh"}` + "\n" +
		`{"eventid":"cowrie.session.closed","session":"recycled-1","timestamp":"2026-12-26T18:00:02Z"}` + "\n"
	session2 := `{"eventid":"cowrie.session.connect","session":"recycled-2","timestamp":"2026-12-26T18:01:00Z","src_ip":"192.0.2.41","dst_port":22,"protocol":"ssh"}` + "\n" +
		`{"eventid":"cowrie.session.closed","session":"recycled-2","timestamp":"2026-12-26T18:01:05Z"}` + "\n"

	if err := os.WriteFile(path, []byte(session1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 1 {
		t.Fatalf("first scan: jobs=%d want 1, err=%v", q.Len(), err)
	}

	// Overwrite the same path in place (preserving its exact inode) with new content of the same length.
	if err := os.WriteFile(path, []byte(session2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.scan(ctx); err != nil || q.Len() != 2 {
		t.Fatalf("scan after same-inode replacement: jobs=%d want 2, err=%v", q.Len(), err)
	}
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
		jsonlOffsets: make(map[fileID]jsonlState),
	}, q
}

func TestFollowResumesAfterRestart(t *testing.T) {
	const (
		login  = `{"eventid":"cowrie.login.success","session":"a","timestamp":"2026-01-01T00:00:00Z"}` + "\n"
		input  = `{"eventid":"cowrie.command.input","session":"a","timestamp":"2026-01-01T00:00:01Z","input":"id"}` + "\n"
		closed = `{"eventid":"cowrie.session.closed","session":"a","timestamp":"2026-01-01T00:00:02Z"}` + "\n"
		other  = `{"eventid":"cowrie.session.closed","session":"b","timestamp":"2026-01-01T00:00:03Z"}` + "\n"
	)
	appendTo := func(t *testing.T, path, data string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(data); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// scanOnce simulates one process lifetime and returns the jobs it emitted.
	scanOnce := func(t *testing.T, path string) []pipeline.AnalysisJob {
		t.Helper()
		reader, q := newTestReader(t, options{cowrie: path})
		defer func() { _ = reader.Close() }()
		if err := reader.scan(context.Background()); err != nil {
			t.Fatal(err)
		}
		var jobs []pipeline.AnalysisJob
		for q.Len() > 0 {
			job, err := q.Dequeue(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			jobs = append(jobs, job)
		}
		return jobs
	}
	expect := func(t *testing.T, jobs []pipeline.AnalysisJob, id string, events int) {
		t.Helper()
		if len(jobs) != 1 || jobs[0].JobID != id || len(jobs[0].Events) != events {
			t.Fatalf("jobs = %+v, want %s with %d events", jobs, id, events)
		}
	}

	t.Run("open session and partial line", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cowrie.json")
		appendTo(t, path, login+input[:20])
		if jobs := scanOnce(t, path); len(jobs) != 0 {
			t.Fatalf("jobs = %+v", jobs)
		}
		appendTo(t, path, input[20:]+closed)
		expect(t, scanOnce(t, path), "job-000001-a", 3)
		if jobs := scanOnce(t, path); len(jobs) != 0 {
			t.Fatalf("replayed jobs: %+v", jobs)
		}
		appendTo(t, path, other)
		expect(t, scanOnce(t, path), "job-000002-b", 1)
	})

	t.Run("rotated while stopped", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cowrie.json")
		appendTo(t, path, login)
		scanOnce(t, path)
		appendTo(t, path, input)
		if err := os.Rename(path, path+".2026-01-01"); err != nil {
			t.Fatal(err)
		}
		appendTo(t, path, closed)
		expect(t, scanOnce(t, path), "job-000001-a", 3)
	})

	for name, repoint := range map[string]bool{"symlink target rotated": false, "symlink repointed": true} {
		t.Run(name, func(t *testing.T) {
			logs := t.TempDir()
			target := filepath.Join(logs, "cowrie.json")
			link := filepath.Join(t.TempDir(), "cowrie.json")
			appendTo(t, target, login)
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			scanOnce(t, link)
			appendTo(t, target, input)
			if repoint {
				next := filepath.Join(t.TempDir(), "cowrie.json")
				appendTo(t, next, closed)
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(next, link); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Rename(target, target+".2026-01-01"); err != nil {
					t.Fatal(err)
				}
				appendTo(t, target, closed)
			}
			expect(t, scanOnce(t, link), "job-000001-a", 3)
		})
	}

	for name, replacement := range map[string]string{
		"truncated while stopped": other,
		"rewritten in place":      other + strings.Repeat("\n", len(closed)),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cowrie.json")
			appendTo(t, path, closed)
			expect(t, scanOnce(t, path), "job-000001-a", 1)
			if err := os.WriteFile(path, []byte(replacement), 0o600); err != nil {
				t.Fatal(err)
			}
			expect(t, scanOnce(t, path), "job-000002-b", 1)
		})
	}

	t.Run("corrupt state is not silently replayed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cowrie.json")
		appendTo(t, path, closed)
		appendTo(t, path+".sessionizer-state", "{")
		reader, q := newTestReader(t, options{cowrie: path})
		defer func() { _ = reader.Close() }()
		if err := reader.scan(context.Background()); err == nil || q.Len() != 0 {
			t.Fatalf("err = %v, jobs = %d", err, q.Len())
		}
	})
}

func TestFollowDoesNotOverwriteNonStateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cowrie.json")
	record := `{"eventid":"cowrie.session.closed","session":"a","timestamp":"2026-01-01T00:00:00Z"}` + "\n"
	if err := os.WriteFile(path, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, q := newTestReader(t, options{cowrie: path, stateFile: path})
	defer func() { _ = reader.Close() }()
	if err := reader.scan(context.Background()); err == nil || q.Len() != 0 {
		t.Fatalf("err = %v, jobs = %d", err, q.Len())
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != record {
		t.Fatalf("log was modified: %q, %v", data, err)
	}
}

func TestFollowRestartsWithUnlistableLogDirectory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can list any directory")
	}
	record := func(session string) string {
		return `{"eventid":"cowrie.session.closed","session":"` + session + `","timestamp":"2026-01-01T00:00:00Z"}` + "\n"
	}
	for name, rotate := range map[string]bool{"live log": false, "rotated log": true} {
		t.Run(name, func(t *testing.T) {
			logs := t.TempDir()
			target := filepath.Join(logs, "cowrie.json")
			link := filepath.Join(t.TempDir(), "cowrie.json")
			if err := os.WriteFile(target, []byte(record("a")), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			scanOnce := func() int {
				t.Helper()
				reader, q := newTestReader(t, options{cowrie: link, stateFile: link + ".state"})
				defer func() { _ = reader.Close() }()
				if err := reader.scan(context.Background()); err != nil {
					t.Fatal(err)
				}
				return q.Len()
			}
			scanOnce()
			if rotate {
				if err := os.Rename(target, target+".1"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, []byte(record("b")), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				f, err := os.OpenFile(target, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = f.WriteString(record("b"))
				if closeErr := f.Close(); err != nil || closeErr != nil {
					t.Fatal(err, closeErr)
				}
			}
			if err := os.Chmod(logs, 0o100); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(logs, 0o700) })
			if jobs := scanOnce(); jobs != 1 {
				t.Fatalf("jobs = %d, want only the new session", jobs)
			}
		})
	}
}

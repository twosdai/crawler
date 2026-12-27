package pipeline

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/api"
	"github.com/twosdai/crawler/internal/storage"
)

func TestPostgresPipeline(t *testing.T) {
	dsn := os.Getenv("CRAWLER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set CRAWLER_TEST_DATABASE_URL to an empty TimescaleDB database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	producerDB, err := storage.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = producerDB.Close() }()
	workerDB, err := storage.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("reapply migrations: %v", err)
	}
	defer func() { _ = workerDB.Close() }()
	workerQueue := NewPostgresJobQueue(workerDB)
	if err := workerQueue.Enqueue(ctx, AnalysisJob{}); err == nil {
		t.Fatal("accepted a job with no ID")
	}
	emptyCtx, stop := context.WithTimeout(ctx, 125*time.Millisecond)
	defer stop()
	if _, err := workerQueue.Dequeue(emptyCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("empty queue: %v", err)
	}
	dedup := NewPostgresDedupStore(workerDB)
	if _, found, err := dedup.LookupSession(ctx, sha256.Sum256(nil)); err != nil || found {
		t.Fatalf("empty dedup store: found=%v, err=%v", found, err)
	}
	if err := dedup.StoreSession(ctx, sha256.Sum256(nil), CachedSessionAnalysis{AnalysisJSON: []byte("not JSON")}); err == nil {
		t.Fatal("accepted invalid cache JSON")
	}
	producerQueue := NewPostgresJobQueue(producerDB)
	sessionizer, err := NewSessionizer(producerQueue, SessionizerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.Open(filepath.Join("testdata", "cowrie_session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fixture.Close() }()
	jobs, err := sessionizer.IngestJSONL(ctx, fixture)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("ingest jobs: %d, %v", len(jobs), err)
	}
	if err := producerQueue.Enqueue(ctx, jobs[0]); err != nil {
		t.Fatalf("idempotent enqueue: %v", err)
	}
	ai := &MockAIProvider{}
	orchestrator, err := NewOrchestrator(dedup, &StaticAnalyzer{}, ai, nil)
	if err != nil {
		t.Fatal(err)
	}
	orchestrator.Artifacts = DirArtifactLoader{Dir: filepath.Join("testdata", "artifacts")}
	store := storage.NewPostgresStore(workerDB)
	missingSHA := strings.Repeat("c", 64)
	var hash [sha256.Size]byte
	for i, queued := range jobs {
		job, err := workerQueue.Dequeue(ctx)
		if err != nil || job.JobID != queued.JobID {
			t.Fatalf("dequeue: job=%q, err=%v", job.JobID, err)
		}
		report, err := orchestrator.ProcessJob(ctx, job)
		if err != nil || len(report.Payloads) != 1 || report.Deduplicated != (i == 1) {
			t.Fatalf("process job %d: payloads=%d, deduplicated=%v, err=%v", i, len(report.Payloads), report.Deduplicated, err)
		}
		if i == 0 {
			hash = SessionDedupKey(report.Timeline.Commands, job.PayloadSHAs)
		} else {
			job.PayloadSHAs = append(job.PayloadSHAs, missingSHA)
			report.Payloads = nil
		}
		record, err := ToAttackReport(report, job, "local")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SaveAttackReport(ctx, record); err != nil {
			t.Fatal(err)
		}
		if err := workerQueue.Finish(ctx, job.JobID, nil); err != nil {
			t.Fatal(err)
		}
		if err := workerQueue.Finish(ctx, job.JobID, nil); err == nil {
			t.Fatal("finished a job twice")
		}
		invalid := record
		invalid.Timeline = []storage.TimelineEvent{{OccurredAt: record.Attack.StartedAt, Sequence: -1}}
		if err := store.SaveAttackReport(ctx, invalid); err == nil {
			t.Fatal("saved invalid timeline")
		}
		saved, err := store.GetAttackTimeline(ctx, record.Attack.ID)
		if err != nil || len(saved) != len(record.Timeline) {
			t.Fatalf("transaction did not preserve timeline: %d, %v", len(saved), err)
		}
	}
	if p, err := store.GetPayload(ctx, jobs[0].PayloadSHAs[0]); err != nil || p.SizeBytes == 0 || len(p.Attacks) != 2 {
		t.Fatalf("existing payload metadata: %+v, %v", p, err)
	}
	if ai.Calls() != 1 {
		t.Fatalf("wanted one AI invocation; got %d", ai.Calls())
	}
	cached, found, err := NewPostgresDedupStore(producerDB).LookupSession(ctx, hash)
	if err != nil || !found || len(cached.LinkedSessions) != 2 {
		t.Fatalf("shared session links: %+v, %v", cached, err)
	}
	payloadSHA := jobs[0].PayloadSHAs[0]
	payload, found, err := dedup.LookupPayload(ctx, strings.ToUpper(payloadSHA))
	if err != nil || !found || len(payload.SeenInSessions) != 2 {
		t.Fatalf("shared payload links: %+v, %v", payload, err)
	}

	handler := api.NewHandlerWithConfig(api.Config{
		Store: storage.NewPostgresStore(producerDB),
		Keys:  []api.APIKey{{Name: "test", Hash: sha256.Sum256([]byte("test-only")), Scopes: []string{"read"}}},
	})
	for _, tc := range []struct{ path, want string }{
		{"/v1/attacks?src_ip=198.51.100.10", "sess-wave-01"},
		{"/v1/attacks/sess-wave-01/timeline", "session_closed"},
		{"/v1/attacks/sess-wave-01/analysis", payloadSHA},
		{"/v1/payloads/" + payloadSHA, "sess-wave-02"},
		{"/v1/payloads/" + missingSHA, "sess-wave-02"},
		{"/v1/trends?from=2026-12-26T17:00:00Z&to=2026-12-26T19:00:00Z", "ssh"},
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, tc.path, nil)
		request.Header.Set("Authorization", "Bearer test-only")
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), tc.want) {
			t.Errorf("%s: got %d %s; want %q", tc.path, response.Code, response.Body.String(), tc.want)
		}
	}
}

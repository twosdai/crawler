package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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

func TestCowrieJobJSONB(t *testing.T) {
	events, err := ParseCowrieJSONL(strings.NewReader(
		`{"eventid":"cowrie.command.input","session":"s","input":"echo\u0000x"}` + "\n" +
			`{"eventid":"cowrie.login.success","session":"s","username":"a\u0000b","password":"p\u0000w","message":"log\u0000text"}`))
	if err != nil {
		t.Fatal(err)
	}
	data, err := storage.MarshalJSONB(AnalysisJob{JobID: "job", Events: events})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `\u0000`) {
		t.Fatal("queued JSONB payload contains a NUL escape")
	}
	var job AnalysisJob
	if err := json.Unmarshal(data, &job); err != nil {
		t.Fatal(err)
	}
	if len(job.Events) != 2 || job.Events[0].Input != "echo�x" ||
		job.Events[1].Username != "a�b" || job.Events[1].Password != "p�w" || job.Events[1].Message != "log�text" {
		t.Fatalf("queued events were not sanitized: %+v", job.Events)
	}
}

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
	nulJobID := "job-nul\x00test"
	if err := workerQueue.Enqueue(ctx, AnalysisJob{JobID: nulJobID, Events: []CowrieEvent{{Input: "echo\x00x"}}}); err != nil {
		t.Fatalf("enqueue job with NUL bytes: %v", err)
	}
	nulJob, err := workerQueue.Dequeue(ctx)
	if err != nil || nulJob.JobID != "job-nul�test" || len(nulJob.Events) != 1 || nulJob.Events[0].Input != "echo�x" {
		t.Fatalf("dequeue sanitized job: %+v, %v", nulJob, err)
	}
	if err := workerQueue.Finish(ctx, nulJobID, nil); err != nil {
		t.Fatalf("finish sanitized job: %v", err)
	}
	dedup := NewPostgresDedupStore(workerDB)
	defaultVersion := AnalysisVersion{ModelVersion: "mock-deterministic-v1", SandboxVersion: "static-only;analysis=elf-bounds-v1"}
	if _, found, err := dedup.LookupSession(ctx, sha256.Sum256(nil), defaultVersion); err != nil || found {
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
	cached, found, err := NewPostgresDedupStore(producerDB).LookupSession(ctx, hash, defaultVersion)
	if err != nil || !found || len(cached.LinkedSessions) != 2 {
		t.Fatalf("shared session links: %+v, %v", cached, err)
	}
	if _, found, err := NewPostgresDedupStore(producerDB).LookupSession(ctx, hash, AnalysisVersion{ModelVersion: "model-v2", SandboxVersion: defaultVersion.SandboxVersion}); err != nil || found {
		t.Fatalf("changed model version should miss dedup: found=%v, err=%v", found, err)
	}
	payloadSHA := jobs[0].PayloadSHAs[0]
	payload, found, err := dedup.LookupPayload(ctx, strings.ToUpper(payloadSHA), defaultVersion.SandboxVersion)
	if err != nil || !found || len(payload.SeenInSessions) != 2 {
		t.Fatalf("shared payload links: %+v, %v", payload, err)
	}
	if _, found, err := dedup.LookupPayload(ctx, strings.ToUpper(payloadSHA), "ghidra-11.2"); err != nil || found {
		t.Fatalf("changed sandbox version should miss payload dedup: found=%v, err=%v", found, err)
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

func TestPostgresJobQueueCrashRecovery(t *testing.T) {
	dsn := os.Getenv("CRAWLER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set CRAWLER_TEST_DATABASE_URL to an empty TimescaleDB database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := storage.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	lease := 120 * time.Millisecond
	worker1 := NewPostgresJobQueueWithConfig(db, PostgresJobQueueConfig{LeaseTimeout: lease, MaxAttempts: 3})
	worker2 := NewPostgresJobQueueWithConfig(db, PostgresJobQueueConfig{LeaseTimeout: lease, MaxAttempts: 3})

	jobID := "crash-recovery-" + time.Now().UTC().Format("150405.000000000")
	if err := worker1.Enqueue(ctx, AnalysisJob{JobID: jobID, SessionID: "sess-crash"}); err != nil {
		t.Fatal(err)
	}

	claimed, found, err := worker1.TryDequeue(ctx)
	if err != nil || !found || claimed.JobID != jobID {
		t.Fatalf("worker1 dequeue: job=%q found=%v err=%v", claimed.JobID, found, err)
	}

	// While worker1's lease is active, worker2 cannot steal the job.
	if _, found, err := worker2.TryDequeue(ctx); err != nil || found {
		t.Fatalf("worker2 stole active job: found=%v err=%v", found, err)
	}

	// Simulate worker1 hard crash: no Finish/Requeue, lease expires.
	time.Sleep(lease + 60*time.Millisecond)

	reclaimed, found, err := worker2.TryDequeue(ctx)
	if err != nil || !found || reclaimed.JobID != jobID {
		t.Fatalf("worker2 reclaim: job=%q found=%v err=%v", reclaimed.JobID, found, err)
	}

	// Stale worker1 waking up after GC/pause cannot finish worker2's reclaimed job.
	if err := worker1.Finish(ctx, jobID, nil); err == nil {
		t.Fatal("stale worker1 finished a job reclaimed by worker2")
	}

	// Extending worker2's lease keeps the job from being reclaimed.
	time.Sleep(lease / 2)
	if err := worker2.ExtendLease(ctx, jobID); err != nil {
		t.Fatalf("worker2 ExtendLease: %v", err)
	}
	time.Sleep(lease / 2)
	if _, found, err := worker1.TryDequeue(ctx); err != nil || found {
		t.Fatalf("worker1 stole extended job: found=%v err=%v", found, err)
	}

	if err := worker2.Finish(ctx, jobID, nil); err != nil {
		t.Fatalf("worker2 Finish: %v", err)
	}

	// Verify poison-pill jobs stop being reclaimed once MaxAttempts is exhausted.
	poisonID := "poison-job-" + time.Now().UTC().Format("150405.000000000")
	poisonQueue := NewPostgresJobQueueWithConfig(db, PostgresJobQueueConfig{LeaseTimeout: 50 * time.Millisecond, MaxAttempts: 2})
	if err := poisonQueue.Enqueue(ctx, AnalysisJob{JobID: poisonID, SessionID: "sess-poison"}); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		got, found, err := poisonQueue.TryDequeue(ctx)
		if err != nil || !found || got.JobID != poisonID {
			t.Fatalf("poison attempt %d: job=%q found=%v err=%v", attempt, got.JobID, found, err)
		}
		time.Sleep(80 * time.Millisecond)
	}
	if got, found, err := poisonQueue.TryDequeue(ctx); err != nil || found {
		t.Fatalf("expected poison job to fail after MaxAttempts, got job=%q found=%v err=%v", got.JobID, found, err)
	}
	var status string
	if err := db.QueryRowContext(ctx, "SELECT status FROM pipeline_jobs WHERE job_id = $1", poisonID).Scan(&status); err != nil || status != "failed" {
		t.Fatalf("poison job status = %q, err = %v; want failed", status, err)
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

func TestLoadLLMAPIKey(t *testing.T) {
	for _, tt := range []struct {
		name, source, env, want string
		wantErr                 bool
	}{
		{name: "systemd credential wins", source: "  file-key\n", env: "env-key", want: "file-key"},
		{name: "missing file falls back", env: " env-key ", want: "env-key"},
		{name: "neither configured"},
		{name: "blank file fails closed", source: " \n", env: "env-key", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("CREDENTIALS_DIRECTORY", dir)
			t.Setenv("CRAWLER_LLM_API_KEY", tt.env)
			if tt.source != "" {
				if err := os.WriteFile(filepath.Join(dir, "llm-api-key"), []byte(tt.source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := loadLLMAPIKey(); got != tt.want || (err != nil) != tt.wantErr {
				t.Fatalf("credential result did not match expected source (error: %v)", err)
			}
		})
	}
}

func TestAIModelFlagPrecedence(t *testing.T) {
	t.Setenv("CRAWLER_LLM_ENDPOINT", "https://openrouter.ai/api/v1")
	t.Setenv("CRAWLER_LLM_MODEL", "env/model")
	t.Setenv("CRAWLER_LLM_API_KEY", "test-key")
	t.Setenv("CRAWLER_AI_DAILY_TOKEN_BUDGET", "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	for _, tt := range []struct {
		name  string
		args  []string
		model string
	}{
		{name: "env fallback", model: "env/model"},
		{name: "flag wins", args: []string{"-ai-model=flag/model"}, model: "flag/model"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("worker", flag.ContinueOnError)
			var opts options
			opts.bindModelFlag(fs)
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			p, err := newAIProvider(opts)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.(pipeline.ModelVersioner).ModelVersion(); got != "https://openrouter.ai/api/v1|"+tt.model {
				t.Fatalf("model version = %q, want model %q", got, tt.model)
			}
		})
	}
}

func TestRunQueueRequeuesInterruptedJob(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := pipeline.ParseCowrieJSONL(bytes.NewBufferString(
		`{"eventid":"cowrie.session.connect","session":"interrupted","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.10","dst_port":22,"protocol":"ssh"}`))
	if err != nil {
		t.Fatal(err)
	}
	queue := &interruptedQueue{job: pipeline.AnalysisJob{JobID: "job", SessionID: "interrupted", Events: events}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, err := pipeline.NewOrchestrator(nil, nil, &pipeline.MockAIProvider{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	err = runQueue(ctx, orch, queue, cancelingWriter{cancel: cancel}, false)
	if !errors.Is(err, context.Canceled) || queue.requeued != "job" {
		t.Fatalf("requeued %q, returned %v", queue.requeued, err)
	}
}

type cancelingWriter struct{ cancel context.CancelFunc }

func (w cancelingWriter) SaveAttackReport(ctx context.Context, _ storage.AttackReport) error {
	w.cancel()
	return ctx.Err()
}

type interruptedQueue struct {
	workerQueue
	job      pipeline.AnalysisJob
	requeued string
}

func (q *interruptedQueue) Dequeue(context.Context) (pipeline.AnalysisJob, error) {
	return q.job, nil
}

func (q *interruptedQueue) Requeue(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 5*time.Second {
		return errors.New("requeue needs a short timeout")
	}
	q.requeued = id
	return nil
}

func TestRunFile(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	orch, err := pipeline.NewOrchestrator(nil, nil, &pipeline.MockAIProvider{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := filepath.Join("..", "..", "internal", "pipeline", "testdata")
	orch.Artifacts = pipeline.DirArtifactLoader{Dir: filepath.Join(fixtures, "artifacts")}
	store := storage.NewMemoryStore(storage.MemoryData{})
	var out bytes.Buffer
	if err := runFile(ctx, orch, store, options{cowrie: filepath.Join(fixtures, "cowrie_session.jsonl")}, &out); err != nil {
		t.Fatal(err)
	}
	var reports []pipeline.PipelineReport
	if err := json.Unmarshal(out.Bytes(), &reports); err != nil || len(reports) != 2 {
		t.Fatalf("reports: %d, %v", len(reports), err)
	}
	if _, total, err := store.ListAttacks(ctx, storage.AttackFilter{}); err != nil || total != 2 {
		t.Fatalf("saved attacks: %d, %v", total, err)
	}
	path := filepath.Join(t.TempDir(), "cowrie.jsonl")
	if err := runFile(ctx, orch, nil, options{cowrie: path}, &out); err == nil {
		t.Fatal("accepted a missing input file")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runFile(ctx, orch, nil, options{cowrie: path}, &out); err != nil || out.String() != "[]\n" {
		t.Fatalf("empty output: %q, %v", out.String(), err)
	}
}

func TestRunQueueExtendsLeaseWhileProcessing(t *testing.T) {
	ctx := context.Background()
	events, err := pipeline.ParseCowrieJSONL(bytes.NewBufferString(
		`{"eventid":"cowrie.session.connect","session":"slow","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.10","dst_port":22,"protocol":"ssh"}`))
	if err != nil {
		t.Fatal(err)
	}
	queue := &heartbeatQueue{
		job:   pipeline.AnalysisJob{JobID: "slow-job", SessionID: "slow", Events: events},
		lease: 45 * time.Millisecond,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, err := pipeline.NewOrchestrator(nil, nil, &pipeline.MockAIProvider{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := runQueue(ctx, orch, queue, slowWriter{delay: 90 * time.Millisecond}, true); err != nil {
		t.Fatalf("runQueue: %v", err)
	}
	if queue.extends.Load() == 0 {
		t.Fatal("expected at least one lease extension during slow job processing")
	}
	if !queue.finished.Load() {
		t.Fatal("expected Finish to be called")
	}
}

type slowWriter struct {
	delay time.Duration
	saved *atomic.Int64
}

func (w slowWriter) SaveAttackReport(ctx context.Context, _ storage.AttackReport) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(w.delay):
		if w.saved != nil {
			w.saved.Add(1)
		}
		return nil
	}
}

type heartbeatQueue struct {
	job       pipeline.AnalysisJob
	lease     time.Duration
	extendErr error
	dequeued  atomic.Bool
	extends   atomic.Int64
	finished  atomic.Bool
	requeued  atomic.Bool
}

func (q *heartbeatQueue) Dequeue(context.Context) (pipeline.AnalysisJob, error) {
	return q.job, nil
}

func (q *heartbeatQueue) TryDequeue(context.Context) (pipeline.AnalysisJob, bool, error) {
	if q.dequeued.CompareAndSwap(false, true) {
		return q.job, true, nil
	}
	return pipeline.AnalysisJob{}, false, nil
}

func (q *heartbeatQueue) PendingDepth(context.Context) (int64, error) { return 0, nil }

func (q *heartbeatQueue) Finish(context.Context, string, error) error {
	q.finished.Store(true)
	return nil
}

func (q *heartbeatQueue) Requeue(context.Context, string) error {
	q.requeued.Store(true)
	return nil
}

func (q *heartbeatQueue) LeaseDuration() time.Duration { return q.lease }

func (q *heartbeatQueue) ExtendLease(context.Context, string) error {
	q.extends.Add(1)
	return q.extendErr
}

func TestRunQueueSkipsSaveWhenLeaseLost(t *testing.T) {
	ctx := context.Background()
	events, err := pipeline.ParseCowrieJSONL(bytes.NewBufferString(
		`{"eventid":"cowrie.session.connect","session":"lost","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.11","dst_port":22,"protocol":"ssh"}`))
	if err != nil {
		t.Fatal(err)
	}
	queue := &heartbeatQueue{
		job:       pipeline.AnalysisJob{JobID: "lost-job", SessionID: "lost", Events: events},
		lease:     time.Minute,
		extendErr: pipeline.ErrJobLeaseLost,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, err := pipeline.NewOrchestrator(nil, nil, &pipeline.MockAIProvider{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	var saved atomic.Int64
	if err := runQueue(ctx, orch, queue, slowWriter{saved: &saved}, true); err != nil {
		t.Fatalf("runQueue: %v", err)
	}
	if saved.Load() != 0 {
		t.Fatalf("expected expired worker not to save report, got %d saves", saved.Load())
	}
	if queue.finished.Load() {
		t.Fatal("expected Finish not to be called after lease loss")
	}
}

func TestRunQueueRequeuesOnTransientLeaseCheckError(t *testing.T) {
	ctx := context.Background()
	events, err := pipeline.ParseCowrieJSONL(bytes.NewBufferString(
		`{"eventid":"cowrie.session.connect","session":"transient","timestamp":"2026-12-26T18:00:00Z","src_ip":"192.0.2.12","dst_port":22,"protocol":"ssh"}`))
	if err != nil {
		t.Fatal(err)
	}
	queue := &heartbeatQueue{
		job:       pipeline.AnalysisJob{JobID: "transient-job", SessionID: "transient", Events: events},
		lease:     time.Minute,
		extendErr: errors.New("connection reset by peer"),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, err := pipeline.NewOrchestrator(nil, nil, &pipeline.MockAIProvider{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	var saved atomic.Int64
	if err := runQueue(ctx, orch, queue, slowWriter{saved: &saved}, true); err == nil {
		t.Fatal("expected once-mode runQueue to report transient failure")
	}
	if saved.Load() != 0 {
		t.Fatalf("expected no report save on transient lease verification error, got %d", saved.Load())
	}
	if queue.finished.Load() {
		t.Fatal("expected Finish not to mark job permanently failed on transient lease check error")
	}
	if !queue.requeued.Load() {
		t.Fatal("expected job to be requeued for retry on transient lease check error")
	}
}

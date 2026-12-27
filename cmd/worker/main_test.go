package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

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

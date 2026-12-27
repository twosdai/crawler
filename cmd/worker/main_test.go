package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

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

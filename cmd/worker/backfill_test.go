package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

type backfillFake struct {
	hashes []string
	saved  map[string]int
}

func (f *backfillFake) PayloadsWithoutFunctions(context.Context) ([]string, error) {
	return f.hashes, nil
}

func (f *backfillFake) SavePayloadFunctions(_ context.Context, sha string, functions []storage.Function) error {
	f.saved[sha] = len(functions)
	return nil
}

func (f *backfillFake) Load(_ context.Context, digest string) (string, []byte, error) {
	if digest == "missing" {
		return "", nil, os.ErrNotExist
	}
	return "sample", []byte("\x7fELFdata"), nil
}

func (f *backfillFake) Decompile(context.Context, pipeline.PayloadFormat, string, []byte) (pipeline.SandboxResult, error) {
	return pipeline.SandboxResult{Tool: "ghidra", Functions: []storage.Function{{Name: "main"}}}, nil
}

func TestBackfillSkipsFailuresAndIndexesTheRest(t *testing.T) {
	digest := sha256.Sum256([]byte("\x7fELFdata"))
	good := hex.EncodeToString(digest[:])
	fake := &backfillFake{hashes: []string{"missing", "mismatch", good}, saved: map[string]int{}}
	err := backfillFunctions(context.Background(), fake, fake, fake, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || len(fake.saved) != 1 || fake.saved[good] != 1 {
		t.Fatalf("saved = %v, err = %v", fake.saved, err)
	}
}

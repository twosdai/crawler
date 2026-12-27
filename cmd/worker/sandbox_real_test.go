package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/twosdai/crawler/internal/pipeline"
)

func TestRealSandboxWorkerRun(t *testing.T) {
	fixtures := os.Getenv("CRAWLER_SANDBOX_FIXTURES")
	if fixtures == "" {
		t.Skip("CRAWLER_SANDBOX_FIXTURES not set; run make test-sandbox")
	}
	data, err := os.ReadFile(filepath.Join(fixtures, "hello.elf"))
	if err != nil {
		t.Fatal(err)
	}
	cowrie := filepath.Join(t.TempDir(), "cowrie.json")
	events := fmt.Sprintf(`{"eventid":"cowrie.session.file_download","session":"s1","timestamp":"2026-01-01T00:00:00Z","shasum":"%x"}
{"eventid":"cowrie.session.closed","session":"s1","timestamp":"2026-01-01T00:00:01Z"}
`, sha256.Sum256(data))
	if err := os.WriteFile(cowrie, []byte(events), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	opts := options{cowrie: cowrie, artifacts: fixtures, sandbox: true, once: true}
	if err := run(context.Background(), opts, "", slog.New(slog.NewTextHandler(io.Discard, nil)), &out); err != nil {
		t.Fatal(err)
	}
	var reports []pipeline.PipelineReport
	if err := json.Unmarshal(out.Bytes(), &reports); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || len(reports[0].Payloads) != 1 {
		t.Fatalf("unexpected reports: %s", out.String())
	}
	payload := reports[0].Payloads[0]
	if payload.DecompilerUsed != "ghidra" || !strings.Contains(payload.DecompiledCode, "CRAWLER-HARMLESS-FIXTURE") ||
		!slices.Contains(payload.RuleMatches, "crawler_test_fixture") {
		t.Errorf("tool = %q, rules = %v, warnings = %v", payload.DecompilerUsed, payload.RuleMatches, payload.Warnings)
	}
}

package pipeline

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func elfBoundsFixture(t *testing.T, sectionOff uint64, prog elf.Prog64) []byte {
	t.Helper()
	h := elf.Header64{Phoff: 64, Phentsize: 56, Phnum: 1, Shoff: sectionOff, Shentsize: 64, Shnum: 1}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	h.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	data := make([]byte, 256)
	for offset, record := range map[int]any{0: h, 64: prog} {
		if _, err := binary.Encode(data[offset:], binary.LittleEndian, record); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

func TestTruncatedELF(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"valid at EOF", elfBoundsFixture(t, 192, elf.Prog64{Type: uint32(elf.PT_LOAD), Off: 128, Filesz: 128}), false},
		{"section table past EOF", elfBoundsFixture(t, 193, elf.Prog64{}), true},
		{"load past EOF", elfBoundsFixture(t, 192, elf.Prog64{Type: uint32(elf.PT_LOAD), Off: 128, Filesz: 129}), true},
		{"dynamic range overflow", elfBoundsFixture(t, 192, elf.Prog64{Type: uint32(elf.PT_DYNAMIC), Off: 128, Filesz: ^uint64(0)}), true},
		{"not ELF", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := truncatedELF(tc.data); got != tc.want {
				t.Errorf("truncatedELF = %t; want %t", got, tc.want)
			}
		})
	}
}

func TestTruncatedELFPreservesDecompilation(t *testing.T) {
	const code = "void example(void) {}"
	execFn := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if !slices.Contains(args, "crawler-ghidra") {
			return nil, nil
		}
		for _, arg := range args {
			if dir, ok := strings.CutSuffix(arg, ":/output:rw"); ok {
				if err := os.WriteFile(filepath.Join(dir, "decompiled.c"), []byte(code), 0o600); err != nil {
					return nil, err
				}
				return nil, os.WriteFile(filepath.Join(dir, "functions.jsonl"), []byte(`{"name":"example","code":"`+code+`"}`), 0o600)
			}
		}
		t.Fatal("sandbox output directory not mounted")
		return nil, nil
	}
	runner, err := NewDockerSandboxRunner(DefaultSandboxConfig(), execFn)
	if err != nil {
		t.Fatal(err)
	}
	analyzer := &StaticAnalyzer{Sandbox: runner}
	res, err := analyzer.Analyze(context.Background(), "truncated.elf", elfBoundsFixture(t, 193, elf.Prog64{}))
	if err != nil || res.DecompiledCode != code || len(res.Functions) != 1 ||
		res.Functions[0].Code != code || res.Functions[0].SymbolSource != TruncatedELF {
		t.Fatalf("partial result = %+v, err = %v", res, err)
	}
}

func TestTruncatedELFRizinFallbackPreservesStatus(t *testing.T) {
	const code = "void example(void)\n{\n}\n"
	execFn := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if slices.Contains(args, "rizin") {
			return []byte(code), nil
		}
		return nil, nil
	}
	runner, err := NewDockerSandboxRunner(DefaultSandboxConfig(), execFn)
	if err != nil {
		t.Fatal(err)
	}
	analyzer := &StaticAnalyzer{Sandbox: runner}
	res, err := analyzer.Analyze(context.Background(), "truncated.elf", elfBoundsFixture(t, 193, elf.Prog64{}))
	if err != nil || !res.TruncatedELF || res.DecompilerUsed != "rizin" || res.DecompiledCode != code || len(res.Functions) != 0 {
		t.Fatalf("fallback result = %+v; err = %v", res, err)
	}
	report, err := ToAttackReport(PipelineReport{
		Timeline: ReplayTimeline{StartTime: time.Unix(1, 0), SrcIP: "192.0.2.1", DstPort: 22, Protocol: "ssh"},
		Payloads: []StaticAnalysisResult{res},
	}, AnalysisJob{SessionID: "session"}, "")
	if err != nil || len(report.Payloads) != 1 || report.Payloads[0].DecompiledSummary != TruncatedELFSummaryPrefix+code {
		t.Fatalf("stored fallback result = %+v; err = %v", report, err)
	}
	res.DecompiledCode = ""
	report, err = ToAttackReport(PipelineReport{
		Timeline: ReplayTimeline{StartTime: time.Unix(1, 0), SrcIP: "192.0.2.1", DstPort: 22, Protocol: "ssh"},
		Payloads: []StaticAnalysisResult{res},
	}, AnalysisJob{SessionID: "session"}, "")
	if err != nil || len(report.Payloads) != 1 || report.Payloads[0].DecompiledSummary != "" {
		t.Fatalf("code-less capture was stored as decompiled text: %+v; err = %v", report, err)
	}
}

func TestTruncatedELFBypassesPreUpgradeCache(t *testing.T) {
	ctx := context.Background()
	raw := elfBoundsFixture(t, 193, elf.Prog64{})
	sha := fmt.Sprintf("%x", sha256.Sum256(raw))
	dedup := NewMemoryDedupStore()
	if err := dedup.StorePayload(ctx, CachedPayloadAnalysis{
		SHA256: sha, SandboxVersion: "static-only", AnalysisJSON: []byte(`{"format":"elf"}`),
	}); err != nil {
		t.Fatal(err)
	}
	orch, err := NewOrchestrator(dedup, &StaticAnalyzer{}, &MockAIProvider{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, sha), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	orch.Artifacts = DirArtifactLoader{Dir: dir}
	for _, session := range []string{"first", "second"} {
		report, err := orch.ProcessJob(ctx, AnalysisJob{JobID: session, SessionID: session, PayloadSHAs: []string{sha}})
		if err != nil || len(report.Payloads) != 1 || !report.Payloads[0].TruncatedELF {
			t.Fatalf("%s analysis = %+v; err = %v", session, report.Payloads, err)
		}
	}
	if got := orch.Stats.PayloadCacheHits.Load(); got != 1 {
		t.Fatalf("payload cache hits = %d; want one hit only after reanalysis", got)
	}
}

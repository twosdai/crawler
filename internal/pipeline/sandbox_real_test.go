package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/twosdai/crawler/internal/storage"
)

const fixtureMarker = "CRAWLER-HARMLESS-FIXTURE"

// sandboxFixture returns a test binary built by `make test-sandbox`.
func sandboxFixture(t *testing.T, name string) []byte {
	t.Helper()
	dir := os.Getenv("CRAWLER_SANDBOX_FIXTURES")
	if dir == "" {
		t.Skip("CRAWLER_SANDBOX_FIXTURES not set; run make test-sandbox")
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRealSandboxAnalyzesFixtures(t *testing.T) {
	elfData := sandboxFixture(t, "hello.elf")
	jarData := sandboxFixture(t, "hello.jar")

	// The rizin image has no crawler-ghidra, which forces the fallback path.
	fallback := DefaultSandboxConfig()
	fallback.GhidraImage = fallback.RizinImage

	for _, tc := range []struct {
		name, file, tool, code string
		data                   []byte
		cfg                    SandboxConfig
	}{
		{"ghidra", "hello.elf", "ghidra", fixtureMarker, elfData, DefaultSandboxConfig()},
		{"rizin", "hello.elf", "rizin", fixtureMarker, elfData, fallback},
		{"jadx", "hello.jar", "jadx", fixtureMarker, jarData, DefaultSandboxConfig()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner, err := NewDockerSandboxRunner(tc.cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := (&StaticAnalyzer{Sandbox: runner}).Analyze(context.Background(), tc.file, tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if res.DecompilerUsed != tc.tool || !res.SandboxIsolated {
				t.Fatalf("tool = %q, isolated = %v, warnings = %v", res.DecompilerUsed, res.SandboxIsolated, res.Warnings)
			}
			if !strings.Contains(res.DecompiledCode, tc.code) {
				t.Errorf("decompiled code lacks %q:\n%s", tc.code, res.DecompiledCode)
			}
			if tc.tool == "ghidra" && !slices.ContainsFunc(res.Functions, func(f storage.Function) bool {
				return f.Name == "main" && f.Address != "" && f.Code != "" && slices.Contains(f.Callees, "crawler_fixture_banner")
			}) {
				t.Errorf("function export = %+v, warnings = %v", res.Functions, res.Warnings)
			}
			// The marker is compressed inside the JAR, so YARA only sees it in the ELF.
			if tc.file == "hello.elf" && !slices.Contains(res.RuleMatches, "crawler_test_fixture") {
				t.Errorf("RuleMatches = %v, warnings = %v", res.RuleMatches, res.Warnings)
			}
		})
	}
}

func TestRealSandboxHasNoNetwork(t *testing.T) {
	sandboxFixture(t, "hello.elf")
	cfg := DefaultSandboxConfig()
	runner, err := NewDockerSandboxRunner(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runner.runContainer(context.Background(), t.TempDir(), t.TempDir(), cfg.RizinImage, []string{"ls", "/sys/class/net"})
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := strings.Fields(string(out)); !slices.Equal(got, []string{"lo"}) {
		t.Errorf("network interfaces = %v, want only lo", got)
	}
}

func TestRealSandboxRecoversGoFunctions(t *testing.T) {
	const name = "hello-go.elf"
	data := sandboxFixture(t, name)
	runner, err := NewDockerSandboxRunner(DefaultSandboxConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.Decompile(context.Background(), FormatELF, name, data)
	if err != nil || result.Tool != "ghidra" {
		t.Fatalf("decompile: tool = %q, error = %v", result.Tool, err)
	}
	// The user functions must make the bounded export, which is easily filled by
	// the runtime in the binary's original address order.
	mainIndex := slices.IndexFunc(result.Functions, func(f storage.Function) bool {
		return f.RecoveredName == "main.main"
	})
	runtimeIndex := slices.IndexFunc(result.Functions, func(f storage.Function) bool {
		return f.StandardLibrary && f.Package == "runtime"
	})
	if mainIndex < 0 || runtimeIndex < 0 || mainIndex >= runtimeIndex {
		t.Fatalf("main index = %d, runtime index = %d; exported %d functions", mainIndex, runtimeIndex, len(result.Functions))
	}
	main := result.Functions[mainIndex]
	if main.SymbolSource != "Ghidra" || main.Package != "main" || main.StandardLibrary || !strings.HasSuffix(main.SourceFile, "/hello.go") ||
		main.SourceLine <= 0 || !slices.Contains(main.Callees, "main.showBanner") || !strings.Contains(main.Code, "main.showBanner") {
		t.Fatalf("main = %+v", main)
	}
}

func TestRealSandboxRecoversGoFallback(t *testing.T) {
	for _, tc := range []struct {
		file, method string
		sectionless  bool
	}{
		{"hello-go.elf", "pclntab + moduledata", true},
		{"hello-go-recent.elf", "pclntab + moduledata", false},
		{"hello-go-upx.elf", "pclntab + moduledata (UPX unpacked)", false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			data := sandboxFixture(t, tc.file)
			if tc.sectionless {
				// ELF64: clear e_shoff, e_shentsize, e_shnum and e_shstrndx.
				clear(data[40:48])
				clear(data[58:64])
			}
			runner, err := NewDockerSandboxRunner(DefaultSandboxConfig(), nil)
			if err != nil {
				t.Fatal(err)
			}
			result, err := runner.Decompile(context.Background(), FormatELF, tc.file, data)
			if err != nil || result.Tool != "ghidra" {
				t.Fatalf("decompile: tool = %q, error = %v", result.Tool, err)
			}
			if !tc.sectionless {
				dotless := slices.IndexFunc(result.Functions, func(f storage.Function) bool {
					return f.RecoveredName == "miner/pool.Banner" && f.Package == "miner/pool" &&
						f.SourceFile == "miner/pool/banner.go" && !f.StandardLibrary
				})
				std := slices.IndexFunc(result.Functions, func(f storage.Function) bool {
					return f.Package == "internal/abi" && f.StandardLibrary
				})
				if dotless < 0 || std < 0 || dotless >= std {
					t.Fatalf("trimpath package indices: miner/pool = %d, internal/abi = %d", dotless, std)
				}
			}
			for _, f := range result.Functions {
				if f.RecoveredName != "main.main" {
					continue
				}
				if f.SymbolSource != tc.method || f.Package != "main" || f.StandardLibrary ||
					!strings.HasSuffix(f.SourceFile, "/hello.go") || f.SourceLine <= 0 ||
					!slices.Contains(f.Callees, "main.showBanner") || !strings.Contains(f.Code, "main.showBanner") {
					t.Fatalf("main = %+v", f)
				}
				return
			}
			t.Fatalf("main.main missing from %d exported functions", len(result.Functions))
		})
	}
}

func TestRealSandboxRecognizesLegacyGoStdlib(t *testing.T) {
	const name = "hello-go-legacy.elf"
	data := sandboxFixture(t, name)
	clear(data[40:48])
	clear(data[58:64])
	runner, err := NewDockerSandboxRunner(DefaultSandboxConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.Decompile(context.Background(), FormatELF, name, data)
	if err != nil || result.Tool != "ghidra" {
		t.Fatalf("decompile: tool = %q, error = %v", result.Tool, err)
	}
	if !slices.ContainsFunc(result.Functions, func(f storage.Function) bool {
		return f.Package == "runtime/internal/atomic" && f.StandardLibrary &&
			strings.HasPrefix(f.SourceFile, "runtime/internal/atomic/")
	}) {
		t.Fatal("legacy runtime/internal/atomic package not exported as standard library")
	}
}

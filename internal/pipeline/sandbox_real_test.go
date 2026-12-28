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

	// The rizin image has no analyzeHeadless, which forces the fallback path.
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
	if main.Package != "main" || main.StandardLibrary || !strings.HasSuffix(main.SourceFile, "/hello.go") ||
		main.SourceLine <= 0 || !slices.Contains(main.Callees, "main.showBanner") || !strings.Contains(main.Code, "main.showBanner") {
		t.Fatalf("main = %+v", main)
	}
}

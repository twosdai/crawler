package browser

import (
	"slices"
	"strings"
	"testing"

	"github.com/twosdai/crawler/internal/storage"
)

func TestFunctionHighlightCallsAndEntry(t *testing.T) {
	functions := []storage.Function{
		{Name: "entry_wrapper", Callees: []string{"main_helper", "socket", "socket", "outside", "runtime.morestack_noctxt", "memcpy"}},
		{Name: "main_helper"}, {Name: "socket"}, {Name: "pkg.init"}, {Name: "wWinMain", Callees: []string{"wWinMain"}},
		{Name: "scan", Code: "syscall (3);"}, {Name: "comment", Code: `// syscall(3)
"syscall(3)";`},
		{Name: "FUN_1000", RecoveredName: "main.main"},
		{Name: "FUN_2000", RecoveredName: "main.helper", Callees: []string{"FUN_2000"}},
		{Name: "unindexed_syscall", Callees: []string{"outside"}, Code: "outside(); syscall(3); syscall(4);"},
		{Name: "indexed_syscall", Callees: []string{"syscall", "outside"}, Code: "syscall(3); outside();"},
		{Name: "member_syscall", Callees: []string{"outside"}, Code: "outside(); ops->syscall(3); ops.syscall(4);"},
		{Name: "FUN_3000", RecoveredName: "example.org/agent.init.0"},
		{Name: "example.org/agent.init.21"},
		{Name: "example.org/agent.init.helper"},
		{Name: "net/http.init.0", StandardLibrary: true},
		{Name: "main.init.0", StandardLibrary: true},
		{Name: "runtime.init.0"},
		{Name: "fmt.init.0"},
		{Name: "internal/poll.init.0"},
		{Name: "main.init.0"},
		{Name: "main.init"},
		{Name: "fmt.init"},
		{Name: "example.org/agent.init"},
		{Name: "example.org/agent.init.2", StandardLibrary: true},
		{Name: "miner/pool.init.0", StandardLibrary: false},
		{Name: "miner/pool.init"},
	}
	index := functionIndex(functions)
	for _, tc := range []struct {
		row      int
		entry    bool
		external []string
	}{
		{0, true, []string{"socket", "outside"}}, {1, false, nil}, {2, false, nil}, {3, true, nil},
		{4, true, nil}, {5, false, []string{"syscall"}}, {6, false, nil},
		{7, true, nil}, {8, false, nil},
		{9, false, []string{"outside", "syscall"}}, {10, false, []string{"syscall", "outside"}}, {11, false, []string{"outside"}},
		{12, true, nil}, {13, true, nil}, {14, false, nil}, {15, false, nil}, {16, false, nil},
		{17, false, nil}, {18, false, nil}, {19, false, nil}, {20, true, nil},
		{21, true, nil}, {22, false, nil}, {23, true, nil}, {24, false, nil},
		{25, true, nil}, {26, true, nil},
	} {
		f := functions[tc.row]
		h := highlightFunction(f, index, "elf")
		if (h.entry != "") != tc.entry || !slices.Equal(h.External, tc.external) {
			t.Errorf("%s: %#v", f.Name, h)
		}
	}
}

func TestFunctionHighlightNotableText(t *testing.T) {
	code := `
// file: generated.c
/* WARNING: Ignore this noisy decompiler note */
"%s\n"; "%010d"; "\n"; "none"; 'a'; "hello\x01world";
"some readable text"; "generic diagnostics"; "user has logged in";
"runtimeallocschedulertracebacknetworkpoller";
// another readable comment
"https://example.test/test"; "/opt/demo"; "8.8.8.8"; "curl";
/* generic diagnostics */
"https://example.test/test";
"unfinished\"
`
	got := scanFunctionCode(code, "elf").examples
	want := []string{"https://example.test/test", "/opt/demo", "8.8.8.8", "curl"}
	if !slices.Equal(got, want) {
		t.Errorf("notable = %q; want %q", got, want)
	}
	if got := scanFunctionCode("// wget pool.example.test\n/* wget pool.example.test */\n\"node.example.test\";\n\"%08x\\n\";\n\"broken\\\"\n", "elf").examples; !slices.Equal(got, []string{"wget pool.example.test", "node.example.test"}) {
		t.Errorf("comment deduplication and malformed quotes: %q", got)
	}
}

func TestFunctionHighlightUnindexedCalls(t *testing.T) {
	f := storage.Function{Name: "caller", Callees: []string{"FUN_1000", "thunk_FUN_2000", "LAB_3000", "DAT_4000", "SUB_5000"}}
	if got := highlightFunction(f, nil, "elf").External; len(got) != 0 {
		t.Errorf("synthetic callees counted as external: %v", got)
	}
	f.Callees = append(f.Callees, "getaddrinfo")
	f.Code = "syscall(3);"
	if got := highlightFunction(f, nil, "elf").External; !slices.Equal(got, []string{"getaddrinfo", "syscall"}) {
		t.Errorf("external = %v; want getaddrinfo and syscall", got)
	}
}

func TestFunctionHighlightDeeperWork(t *testing.T) {
	code := strings.Repeat("x++;\n", 34)
	index := functionIndex([]storage.Function{{Name: "a"}, {Name: "b"}, {Name: "c"}})
	for _, tc := range []struct {
		f    storage.Function
		deep bool
	}{
		{storage.Function{Name: "complex", Code: code + "while (x) {}"}, true},
		{storage.Function{Name: "short", Code: "while (x) {}"}, false},
		{storage.Function{Name: "comment", Code: code + "// if (x)"}, false},
		{storage.Function{Name: "graph", Code: code + "x++;", Callees: []string{"a", "b", "c"}}, true},
		{storage.Function{Name: "calls", Code: code + "x++;", Callees: []string{"1", "2", "3", "4", "5"}}, true},
		{storage.Function{Name: "repeat", Code: code + "x++;", Callees: []string{"a", "a", "b", "a", "b"}}, false},
		{storage.Function{Name: "runtime.helper", Code: code + "if (x) {}"}, false},
		{storage.Function{Name: "FUN_1000", RecoveredName: "runtime.work", Code: code + "if (x) {}"}, false},
		{storage.Function{Name: "net/http.Serve", StandardLibrary: true, Code: code + "if (x) {}"}, false},
		{storage.Function{Name: "__libc_start", Code: code + "if (x) {}"}, false},
		{storage.Function{}, false},
	} {
		if got := highlightFunction(tc.f, index, "elf"); (got.deep != "") != tc.deep {
			t.Errorf("%s: deep = %q", tc.f.Name, got.deep)
		}
	}
}

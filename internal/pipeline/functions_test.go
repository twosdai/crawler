package pipeline

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/storage"
)

func TestParseDecompiledC(t *testing.T) {
	text := "\n/* WARNING: fake() { */\n\nint main(void)\n\n{\n  // ghost()\n  if (check(\"a(b)\\\"c(\")) {\n    FUN_00101200(1);\n  }\n  return 0;\n}\n\n\nvoid FUN_00101200(int param_1)\n\n{\n  puts(\"x\");\n}\n\nvoid FUN_00101200(void)\n\n{\n}\n\nint truncated(void)\n\n{\n"
	got := ParseDecompiledC(text)
	if len(got) != 3 {
		t.Fatalf("functions = %+v", got)
	}
	if got[0].Name != "main" || !slices.Equal(got[0].Callees, []string{"FUN_00101200", "check"}) {
		t.Fatalf("main = %+v", got[0])
	}
	if got[1].Name != "FUN_00101200" || got[1].Address != "00101200" || !strings.HasPrefix(got[1].Code, "void FUN_00101200(int param_1)") {
		t.Fatalf("second = %+v", got[1])
	}
	if got[2].Name != "FUN_00101200#2" {
		t.Fatalf("duplicate = %+v", got[2])
	}
	if ParseDecompiledC("; rizin listing\nmov eax, 1") != nil {
		t.Fatal("flat listing produced functions")
	}
}

func TestCalledNamesIgnoresCommentMarkersInLiterals(t *testing.T) {
	body := `fetch("http://x.test/a"); run('/'); log("/*"); after(); // don't(1)
/* "quoted(" */ last();`
	if got, want := calledNames(body), []string{"after", "fetch", "last", "log", "run"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestReadFunctions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "functions.jsonl")
	data := `{"name":"main","address":"1","callees":["f"],"code":"int main(){}"}` + "\nnot json\n" +
		`{"name":"main","code":"dup"}` + "\n" + `{"name":""}` + "\n" + `{"name":"f"}` + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readFunctions(path)
	if len(got) != 2 || got[0].Callees[0] != "f" || got[1].Name != "f" {
		t.Fatalf("functions = %+v", got)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if readFunctions(link) != nil || readFunctions(filepath.Join(dir, "missing")) != nil {
		t.Fatal("symlink or missing file was read")
	}
}

func TestFunctionsStayOutOfAutomaticAIInput(t *testing.T) {
	req := AIAnalysisRequest{Payloads: []StaticAnalysisResult{{Functions: []storage.Function{{Name: "secretfn", Code: "int secretfn(){}"}}}}}
	input, err := boundedAIInput(req, 16<<10, 4<<10)
	if err != nil || strings.Contains(string(input), "secretfn") {
		t.Fatalf("input = %s, %v", input, err)
	}
	if len(req.Payloads[0].Functions) != 1 {
		t.Fatal("caller's payloads were modified")
	}
}

type memoryLedger struct{ used int64 }

func (l *memoryLedger) Reserve(_ context.Context, _ time.Time, tokens, limit int64) (bool, error) {
	if l.used+tokens > limit {
		return false, nil
	}
	l.used += tokens
	return true, nil
}

func (l *memoryLedger) Adjust(_ context.Context, _ time.Time, delta int64) error {
	l.used += delta
	return nil
}

func TestCompleteTextUsesLedger(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "response_format") {
			t.Error("plain-text completion forced JSON")
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"plain answer"}}],"usage":{"prompt_tokens":30,"completion_tokens":12}}`))
	}))
	defer server.Close()
	ledger := &memoryLedger{}
	provider, err := NewOpenAICompatibleProvider(OpenAICompatibleConfig{Endpoint: server.URL, APIKey: "k", Model: "m", DailyTokenBudget: 1000, Ledger: ledger})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := provider.CompleteText(context.Background(), "instructions", []byte("{}"), 100)
	if err != nil || answer != "plain answer" || ledger.used != 42 {
		t.Fatalf("answer=%q err=%v used=%d", answer, err, ledger.used)
	}
	ledger.used = 999
	if _, err := provider.CompleteText(context.Background(), "instructions", []byte("{}"), 100); err != ErrTokenBudget {
		t.Fatalf("over budget error = %v", err)
	}
}

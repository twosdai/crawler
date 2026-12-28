package browser

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

type annotationStore struct {
	fakeStore
	annotations map[string]storage.FunctionAnnotation
}

func (s *annotationStore) GetFunctionAnnotation(_ context.Context, sha, key string) (*storage.FunctionAnnotation, error) {
	if annotation, ok := s.annotations[sha+key]; ok {
		return &annotation, nil
	}
	return nil, nil
}

func (s *annotationStore) SaveFunctionAnnotation(_ context.Context, sha, key string, annotation storage.FunctionAnnotation) error {
	s.annotations[sha+key] = annotation
	return nil
}

type annotationAsker struct {
	calls int
	input string
	err   error
}

func TestParseAnnotationMatchesWholeLocalNames(t *testing.T) {
	f := &storage.Function{Code: "iVar10 = iVar2 + 1;"}
	a, err := parseAnnotation(`{"summary":"Updates a value.","locals":{"iVar1":"old","iVar2":"value"}}`, f)
	if err != nil || len(a.Locals) != 1 || a.Locals["iVar2"] != "value" {
		t.Fatalf("locals = %v, error = %v", a.Locals, err)
	}
}

func (a *annotationAsker) CompleteText(_ context.Context, _ string, input []byte, _ int) (string, error) {
	a.calls++
	a.input = string(input)
	return `{"summary":"Reads the supplied <value>.","name":"read_value","locals":{"iVar1":"value"}}`, a.err
}

func TestRecoveredNamesAndFunctionAnnotations(t *testing.T) {
	store := &annotationStore{fakeStore: fakeStore{functions: []storage.Function{
		{Name: "FUN_1234", Code: "return iVar1;"},
		{Name: "main.run", RecoveredName: "main.run", Package: "project/app", SourceFile: "hello.go", SourceLine: 8, SymbolSource: "pclntab + moduledata",
			Code: "void main.run() { FUN_1234(); runtime.printlock(); }"},
		{Name: "runtime.printlock", RecoveredName: "runtime.printlock", Package: "runtime", StandardLibrary: true},
	}}, annotations: make(map[string]storage.FunctionAnnotation)}
	asker := &annotationAsker{}
	h := newHarness(t, store, asker)
	h.signIn(t)

	base := "/payload/" + sha
	body := h.do("GET", base+"?q=PROJECT%2FAPP", nil).Body.String()
	if !strings.Contains(body, "1 of 3 functions") || !strings.Contains(body, "main.run") {
		t.Fatalf("Go package search: %s", body)
	}
	body = h.do("GET", functionURL(sha, "main.run", ""), nil).Body.String()
	for _, want := range []string{"Recovered Go symbol · pclntab &#43; moduledata", "hello.go:8", `name=runtime.printlock">runtime.printlock</a>()`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q: %s", want, body)
		}
	}
	annotate := func(name string, want int) string {
		t.Helper()
		rec := h.do("POST", base+"/annotate", url.Values{"name": {name}})
		if rec.Code != want {
			t.Fatalf("annotate %s = %d, want %d: %s", name, rec.Code, want, rec.Body)
		}
		return rec.Body.String()
	}
	if body := h.do("GET", functionURL(sha, "runtime.printlock", ""), nil).Body.String(); !strings.Contains(body, "Generate summary") ||
		!strings.Contains(body, "Classified as Go standard library") {
		t.Fatalf("AI notes action or standard library hint missing: %s", body)
	}
	if asker.calls != 0 {
		t.Fatal("provider called on GET")
	}
	body = annotate("FUN_1234", http.StatusOK)
	if !strings.Contains(body, "AI-suggested function name: <code>read_value") ||
		!strings.Contains(body, "Reads the supplied &lt;value&gt;.") || !strings.Contains(body, "<code>iVar1</code> → <code>value</code>") ||
		!strings.Contains(asker.input, `"suggest_name":true`) {
		t.Fatalf("suggestion absent or unsafe: %s", body)
	}
	annotate("FUN_1234", http.StatusOK)
	if body := h.do("GET", functionURL(sha, "FUN_1234", ""), nil).Body.String(); asker.calls != 1 || !strings.Contains(body, "read_value") {
		t.Fatalf("cached note not reused; calls=%d, body=%s", asker.calls, body)
	}
	body = annotate("main.run", http.StatusOK)
	if strings.Contains(body, "AI-suggested function name:") || !strings.Contains(asker.input, `"suggest_name":false`) {
		t.Fatalf("recovered name overwritten: %s", body)
	}
	asker.err = pipeline.ErrTokenBudget
	store.functions[0].Code = "return iVar1 + 1;"
	body = annotate("FUN_1234", http.StatusTooManyRequests)
	if !strings.Contains(body, "resets at 00:00 UTC") || len(store.annotations) != 2 {
		t.Fatalf("budget error or cache invalidation: %s", body)
	}
	asker.err = nil
	body = annotate("runtime.printlock", http.StatusOK)
	if !strings.Contains(body, "Classified as Go standard library") || !strings.Contains(body, "Reads the supplied") ||
		strings.Contains(body, "AI-suggested function name:") {
		t.Fatalf("standard library annotation = %s", body)
	}
}

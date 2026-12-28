package browser

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/twosdai/crawler/internal/storage"
)

func TestSessionBrowsing(t *testing.T) {
	store := fakeStore{functions: testFunctions, attacks: []storage.Attack{{ID: "sess-1"}, {ID: "sess-2"}}}
	h := newHarness(t, store, nil)
	for _, path := range []string{"/sessions", "/session/sess-1"} {
		if rec := h.do("GET", path, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s without a session = %d", path, rec.Code)
		}
	}
	h.signIn(t)
	if body := h.do("GET", "/sessions", nil).Body.String(); !strings.Contains(body, `href="/session/sess-1"`) {
		t.Fatalf("sessions: %s", body)
	}
	body := h.do("GET", "/session/sess-1", nil).Body.String()
	if !strings.Contains(body, strings.Repeat("c", 64)) || !strings.Contains(body, "bad.test/&lt;x&gt;.sh") || strings.Contains(body, "secret command") {
		t.Fatalf("session: %s", body)
	}
	if rec := h.do("GET", "/session/nope", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown session = %d", rec.Code)
	}
	for query, other := range map[string]string{"": "c", "?session=sess-2": "d", "?session=forged": "c"} {
		body = h.do("GET", "/payload/"+sha+query, nil).Body.String()
		if !strings.Contains(body, "/payload/"+strings.Repeat(other, 64)+"?session=") || strings.Contains(body, "forged") {
			t.Errorf("%q: %s", query, body)
		}
	}
	if body = h.do("GET", functionURL(sha, "main", "sess-2"), nil).Body.String(); !strings.Contains(body, "name=helper&amp;session=sess-2") {
		t.Fatalf("session not kept: %s", body)
	}
}

func TestArchiveFiles(t *testing.T) {
	store := fakeStore{fileType: "java_jar", summary: "// file: a/A.java\nclass A {}\n// file: b/B.java\nclass B {}\n"}
	asker := &fakeAsker{}
	h := newHarness(t, store, asker)
	h.signIn(t)
	body := h.do("GET", "/payload/"+sha, nil).Body.String()
	if !strings.Contains(body, "2 decompiled files") || !strings.Contains(body, `class="tok-kw">class</span> A`) || strings.Contains(body, `class="tok-kw">class</span> B`) {
		t.Fatalf("first file: %s", body)
	}
	body = h.do("GET", "/payload/"+sha+"?file=b%2FB.java", nil).Body.String()
	if !strings.Contains(body, `class="tok-kw">class</span> B`) || strings.Contains(body, `class="tok-kw">class</span> A`) {
		t.Fatalf("second file: %s", body)
	}
	h.do("POST", "/payload/"+sha+"/ask", url.Values{"file": {"b/B.java"}, "question": {"q"}})
	if !strings.Contains(string(asker.input), "class B") || strings.Contains(string(asker.input), "class A") {
		t.Fatalf("input = %s", asker.input)
	}
}

func TestAskAboutSelection(t *testing.T) {
	asker := &fakeAsker{}
	h := newHarness(t, fakeStore{functions: testFunctions}, asker)
	h.signIn(t)
	view := h.do("GET", functionURL(sha, "main", ""), nil)
	body := view.Body.String()
	if !strings.Contains(body, `data-line="1"`) || !strings.Contains(body, `<details id="ai-session" open>`) || !strings.Contains(body, "Explain how this works") || strings.Index(body, "<aside>") > strings.Index(body, `id="ai-session"`) || !strings.Contains(body, `src="/static/select.js"`) || !strings.Contains(view.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("view: %s", body)
	}
	if rec := h.do("GET", "/static/select.js", nil); rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("script = %d", rec.Code)
	}
	ask := func(code, lines string) (int, string, askInput) {
		asker.input = nil
		rec := h.do("POST", "/payload/"+sha+"/ask", url.Values{"name": {"main"}, "question": {"why?"}, "selected_code": {code}, "selected_lines": {lines}})
		var input askInput
		if asker.input != nil {
			if err := json.Unmarshal(asker.input, &input); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, rec.Body.String(), input
	}
	status, body, input := ask("helper();\r\n</pre><script>", "2-3")
	chosen := input.Untrusted.Selection
	if status != http.StatusOK || chosen == nil || chosen.Code != "helper();\n</pre><script>" || chosen.Lines != "2-3" || input.Untrusted.Functions[0].Name != "main" {
		t.Fatalf("ask = %d %+v", status, chosen)
	}
	if !strings.Contains(body, "About the selection (lines 2-3)") || strings.Contains(body, "</pre><script>") {
		t.Fatalf("answer: %s", body)
	}
	if _, _, input = ask("x", "1;drop"); input.Untrusted.Selection.Lines != "" {
		t.Fatalf("lines = %q", input.Untrusted.Selection.Lines)
	}
	if _, _, input = ask("  ", "1"); input.Untrusted.Selection != nil {
		t.Fatal("blank selection was sent")
	}
	if status, _, input = ask(strings.Repeat("a", maxSelection), "1"); status != http.StatusOK || len(input.Untrusted.Selection.Code) != maxSelection {
		t.Fatalf("limit = %d", status)
	}
	if status, _, _ = ask(strings.Repeat("a", maxSelection+1), "1"); status != http.StatusBadRequest || asker.input != nil {
		t.Fatalf("oversized = %d", status)
	}
}

func TestContextFollowsSelection(t *testing.T) {
	code := "void big()\n" + strings.Repeat("filler();\n", 3000) + "needle();\n"
	function := storage.Function{Name: "big", Code: code}
	payload := &storage.PayloadDetail{Payload: storage.Payload{SHA256: sha}}
	input, _, err := buildAskInput("q", payload, []storage.Function{function}, &function, selection{Lines: "3002", Code: "x"})
	if err != nil || len(input) > maxContextBytes || !strings.Contains(string(input), "needle") {
		t.Fatalf("input lost the selection's context: %d, %v", len(input), err)
	}
}

func TestQuoteMatchesSentSelection(t *testing.T) {
	asker := &fakeAsker{}
	h := newHarness(t, fakeStore{functions: testFunctions}, asker)
	h.signIn(t)
	code := strings.Repeat("<", maxSelection)
	body := h.do("POST", "/payload/"+sha+"/ask", url.Values{"name": {"main"}, "question": {"q"}, "selected_code": {code}}).Body.String()
	var input askInput
	if err := json.Unmarshal(asker.input, &input); err != nil {
		t.Fatal(err)
	}
	sent := input.Untrusted.Selection.Code
	if len(sent) >= len(code) {
		t.Fatalf("selection was not truncated: %d", len(sent))
	}
	if !strings.Contains(body, "<blockquote><pre>"+strings.Repeat("&lt;", len(sent))+"</pre>") {
		t.Fatal("quote differs from what the model received")
	}
}

func TestSessionFilePagination(t *testing.T) {
	h := newHarness(t, fakeStore{files: maxSessionFiles + 1}, nil)
	h.signIn(t)
	last := fmt.Sprintf("%064d", maxSessionFiles)
	body := h.do("GET", "/session/sess-1", nil).Body.String()
	if !strings.Contains(body, "/session/sess-1?page=2") || strings.Contains(body, last) || strings.Contains(body, "Prev") {
		t.Fatalf("page 1: %s", body)
	}
	body = h.do("GET", "/session/sess-1?page=2", nil).Body.String()
	if !strings.Contains(body, last) || !strings.Contains(body, "/session/sess-1?page=1") || strings.Contains(body, "Next") {
		t.Fatalf("page 2: %s", body)
	}
}

func TestLongPrecedingLineKeepsSelection(t *testing.T) {
	code := "void f()\n" + strings.Repeat("<é", 8000) + "\nbefore();\nneedle();\nafter();\n"
	got := around(code, "4")
	if len(got) > 2<<10 || !utf8.ValidString(got) || !strings.HasSuffix(got, "before();\nneedle();\nafter();\n") {
		t.Fatalf("around kept %d bytes", len(got))
	}
	function := storage.Function{Name: "f", Code: code}
	payload := &storage.PayloadDetail{Payload: storage.Payload{SHA256: sha}}
	input, _, err := buildAskInput("q", payload, []storage.Function{function}, &function, selection{Lines: "4", Code: "x"})
	if err != nil || !strings.Contains(string(input), "needle") {
		t.Fatalf("input lost the selection's context: %v", err)
	}
}

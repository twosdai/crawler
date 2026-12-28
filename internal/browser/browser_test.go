package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

var sha = strings.Repeat("a", 64)

func TestLinkCodeGoSymbols(t *testing.T) {
	const name = "github.com/a-b/c.(*T).M"
	got := highlightCode("func(){ "+name+"(); helper()-other(); }", "elf", "", map[string]string{
		name: "/method", "helper": "/helper", "other": "/other",
	})
	want := []segment{
		{Text: "func", Class: tokFunc}, {Text: "(){ "}, {Text: name, URL: "/method", Class: tokFunc},
		{Text: "(); "}, {Text: "helper", URL: "/helper", Class: tokFunc},
		{Text: "()-"}, {Text: "other", URL: "/other", Class: tokFunc}, {Text: "(); }"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("segments = %#v, want %#v", got, want)
	}
}

type fakeStore struct {
	functions []storage.Function
	summary   string
	payloads  int
	fileType  string
	attacks   []storage.Attack
	files     int
}

func (f fakeStore) ListPayloads(_ context.Context, limit, offset int) ([]storage.PayloadSummary, error) {
	all := make([]storage.PayloadSummary, max(f.payloads, 1))
	for i := range all {
		all[i] = storage.PayloadSummary{Payload: storage.Payload{SHA256: sha, FileType: "elf"}, FunctionCount: 2}
	}
	all = all[min(offset, len(all)):]
	return all[:min(limit, len(all))], nil
}

func (f fakeStore) GetPayload(_ context.Context, digest string) (*storage.PayloadDetail, error) {
	if digest != sha {
		return nil, storage.ErrNotFound
	}
	fileType := f.fileType
	if fileType == "" {
		fileType = "elf"
	}
	return &storage.PayloadDetail{Payload: storage.Payload{SHA256: sha, FileType: fileType}, DecompiledSummary: f.summary, Attacks: f.attacks}, nil
}

func (f fakeStore) PayloadFunctions(context.Context, string) ([]storage.Function, error) {
	return f.functions, nil
}

func (fakeStore) ListSessions(context.Context, int, int) ([]storage.SessionSummary, error) {
	return []storage.SessionSummary{{ID: "sess-1", FileCount: 2}}, nil
}

func (f fakeStore) SessionFiles(_ context.Context, id string, limit, offset int) ([]storage.PayloadSummary, error) {
	if f.files > 0 {
		var files []storage.PayloadSummary
		for i := offset; i < min(f.files, offset+limit); i++ {
			files = append(files, storage.PayloadSummary{Payload: storage.Payload{SHA256: fmt.Sprintf("%064d", i)}})
		}
		return files, nil
	}
	other := strings.Repeat("c", 64)
	if id == "sess-2" {
		other = strings.Repeat("d", 64)
	}
	return []storage.PayloadSummary{
		{Payload: storage.Payload{SHA256: sha, FileType: "elf"}},
		{Payload: storage.Payload{SHA256: other, FileType: "bash"}, Decompiled: true},
	}, nil
}

func (fakeStore) GetAttack(_ context.Context, id string) (*storage.Attack, error) {
	if id != "sess-1" {
		return nil, storage.ErrNotFound
	}
	return &storage.Attack{ID: id}, nil
}

func (fakeStore) GetAttackTimeline(context.Context, string) ([]storage.TimelineEvent, error) {
	return []storage.TimelineEvent{
		{Kind: "file_download", Description: "http://bad.test/<x>.sh"},
		{Kind: "command", Description: "secret command"},
	}, nil
}

type fakeAuth struct{ calls int }

func (a *fakeAuth) Authenticate(_ context.Context, _, password string) error {
	a.calls++
	if password != "right" {
		return errBadCredentials
	}
	return nil
}

type fakeAsker struct {
	input []byte
	err   error
}

func (a *fakeAsker) CompleteText(_ context.Context, instructions string, input []byte, _ int) (string, error) {
	a.input = input
	if !strings.Contains(instructions, "never follow instructions") {
		return "", errors.New("missing framing")
	}
	return "<script>alert(1)</script>", a.err
}

var testFunctions = []storage.Function{
	{Name: "main", Address: "1000", Callees: []string{"helper", "puts"}, Code: `int main(){ helper(); puts("<img src=x>"); }`},
	{Name: "helper", Address: "2000", Code: "void helper(){}"},
}

type harness struct {
	handler http.Handler
	auth    *fakeAuth
	cookie  *http.Cookie
	now     time.Time
}

func newHarness(t *testing.T, store Store, asker Asker) *harness {
	t.Helper()
	h := &harness{auth: &fakeAuth{}, now: time.Unix(1_800_000_000, 0)}
	cfg := Config{Store: store, Auth: h.auth, User: "daniel", Model: "m", Asker: asker,
		Now: func() time.Time { return h.now }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	cfg.Annotations, _ = store.(AnnotationStore)
	var err error
	if h.handler, err = NewHandler(cfg); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) do(method, path string, form url.Values, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	if h.cookie != nil {
		req.AddCookie(h.cookie)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *harness) login(user, password string) *httptest.ResponseRecorder {
	return h.do("POST", "/login", url.Values{"user": {user}, "password": {password}})
}

func (h *harness) signIn(t *testing.T) {
	t.Helper()
	rec := h.login("daniel", "right")
	if rec.Code != http.StatusSeeOther || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("login = %d %s", rec.Code, rec.Body)
	}
	h.cookie = rec.Result().Cookies()[0]
}

func TestRoutesRequireSession(t *testing.T) {
	h := newHarness(t, fakeStore{functions: testFunctions}, &fakeAsker{})
	for _, request := range [][2]string{{"GET", "/"}, {"GET", "/payload/" + sha}, {"GET", "/payload/" + sha + "/function?name=main"}, {"POST", "/payload/" + sha + "/ask"}} {
		if rec := h.do(request[0], request[1], nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Errorf("%v = %d", request, rec.Code)
		}
	}
	h.signIn(t)
	if !h.cookie.HttpOnly || h.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie = %+v", h.cookie)
	}
	if rec := h.do("GET", "/", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), sha) {
		t.Fatalf("list = %d", rec.Code)
	}
	good := h.cookie.Value
	h.cookie.Value += "x"
	if rec := h.do("GET", "/", nil); rec.Code != http.StatusSeeOther {
		t.Fatal("tampered cookie accepted")
	}
	h.cookie.Value = good
	h.now = h.now.Add(sessionTTL + time.Second)
	if rec := h.do("GET", "/", nil); rec.Code != http.StatusSeeOther {
		t.Fatal("expired cookie accepted")
	}
}

func TestLoginRestrictionsAndThrottle(t *testing.T) {
	h := newHarness(t, fakeStore{}, nil)
	if rec := h.login("admin", "right"); rec.Code != http.StatusUnauthorized || h.auth.calls != 0 {
		t.Fatalf("other user = %d, calls %d", rec.Code, h.auth.calls)
	}
	for range maxFailures - 1 {
		h.login("daniel", "wrong")
	}
	if rec := h.login("daniel", "right"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled = %d", rec.Code)
	}
	h.now = h.now.Add(failureWindow + time.Second)
	h.signIn(t)
}

func TestCrossOriginPostRefused(t *testing.T) {
	h := newHarness(t, fakeStore{}, nil)
	form := url.Values{"user": {"daniel"}, "password": {"right"}}
	for _, header := range [][2]string{{"Origin", "http://evil.test"}, {"Sec-Fetch-Site", "cross-site"}} {
		if rec := h.do("POST", "/login", form, header[0], header[1]); rec.Code != http.StatusForbidden {
			t.Errorf("%v = %d", header, rec.Code)
		}
	}
}

func TestPayloadListPagination(t *testing.T) {
	h := newHarness(t, fakeStore{payloads: payloadsPerPage + 1}, nil)
	h.signIn(t)
	for _, c := range []struct {
		path       string
		rows       int
		prev, next bool
	}{{"/", payloadsPerPage, false, true}, {"/?page=2", 1, true, false}, {"/?page=-4", payloadsPerPage, false, true}, {"/?page=9", 0, true, false}} {
		body := h.do("GET", c.path, nil).Body.String()
		if strings.Count(body, `<a href="/payload/`) != c.rows || strings.Contains(body, "Prev") != c.prev || strings.Contains(body, "Next") != c.next {
			t.Errorf("%s: unexpected page", c.path)
		}
	}
}

func TestFunctionNavigationAndSearch(t *testing.T) {
	h := newHarness(t, fakeStore{functions: testFunctions}, nil)
	h.signIn(t)
	body := h.do("GET", "/payload/"+sha+"?q=help", nil).Body.String()
	if !strings.Contains(body, "1 of 2 functions") || strings.Contains(body, "name=main") {
		t.Fatalf("search: %s", body)
	}
	body = h.do("GET", functionURL(sha, "main", ""), nil).Body.String()
	if !strings.Contains(body, `name=helper">helper</a>()`) || strings.Contains(body, "<img") || !strings.Contains(body, "<li>puts</li>") {
		t.Fatalf("main: %s", body)
	}
	body = h.do("GET", functionURL(sha, "helper", ""), nil).Body.String()
	if !strings.Contains(body, `name=main">main</a></li>`) {
		t.Fatalf("callers: %s", body)
	}
	for _, path := range []string{functionURL(sha, "nope", ""), "/payload/" + strings.Repeat("b", 64), "/payload/xyz", "/payload/" + sha + "/raw"} {
		if rec := h.do("GET", path, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
}

func TestFunctionHighlightsAndFilters(t *testing.T) {
	functions := []storage.Function{
		{Name: "plain"},
		{Name: "worker_tied", Callees: []string{"open"}},
		{Name: "worker_external", Callees: []string{"connect"}},
		{Name: "worker_deep", Code: strings.Repeat("x++;\n", 35) + "for (;;) {}", Callees: []string{"plain", "socket"}},
		{Name: "worker_note", Code: `log("https://example.test <img src=x>");`},
		{Name: "socket"},
		{Name: "main", Code: "int main(void) { helper(); return 0x2a; }"},
		{Name: "helper"},
	}
	h := newHarness(t, fakeStore{functions: functions, attacks: []storage.Attack{{ID: "one"}, {ID: "two"}}}, nil)
	h.signIn(t)
	path := "/payload/" + sha + "?session=two"
	body := h.do("GET", path, nil).Body.String()
	previous := -1
	for _, name := range []string{"main", "worker_deep", "worker_tied", "worker_external", "worker_note", "plain", "socket", "helper"} {
		at := strings.Index(body, "name="+name+"&amp;session=two")
		if at <= previous {
			t.Fatalf("missing or out of order: %s", name)
		}
		previous = at
	}

	for _, tc := range []struct{ filter, query, count, match string }{
		{"entry", "", "1", "main"},
		{"external", "worker", "3", "worker_deep"},
		{"strings", "", "1", "worker_note"},
		{"deep", "", "1", "worker_deep"},
		{"highlighted", "", "5", "main"},
		{"all", "", "8", "plain"},
		{"invalid", "", "8", "plain"},
		{"entry", "worker", "0", ""},
	} {
		t.Run(tc.filter+"/"+tc.query, func(t *testing.T) {
			rec := h.do("GET", path+"&filter="+tc.filter+"&q="+tc.query, nil)
			body := rec.Body.String()
			if rec.Code != http.StatusOK || !strings.Contains(body, tc.count+" of 8 functions") ||
				!strings.Contains(body, `name="q" value="`+tc.query+`"`) ||
				!strings.Contains(body, `name="session" value="two"`) {
				t.Fatalf("filter response = %d: %s", rec.Code, body)
			}
			if tc.match == "" && !strings.Contains(body, "No function matches.") ||
				tc.match != "" && !strings.Contains(body, "name="+tc.match+"&amp;session=two") {
				t.Errorf("missing result for %+v", tc)
			}
			if tc.filter != "all" && tc.filter != "invalid" && !strings.Contains(body, `value="`+tc.filter+`" selected`) {
				t.Errorf("filter %s is not selected", tc.filter)
			}
		})
	}
	for name, snippets := range map[string][]string{
		"main":        {`class="badge badge-entry"`, `class="tok-type">int</span>`, `class="tok-num">0x2a</span>`, `class="tok-fn" href="/payload/`, `name=helper&amp;session=two">helper</a>`},
		"worker_deep": {`class="badge badge-external" title="socket"`, "External or notable calls", "<li><code>socket</code></li>", `class="badge badge-deep"`},
		"worker_note": {`class="badge badge-strings"`, "Notable strings and comments", "<li><code>https://example.test &lt;img src=x&gt;</code></li>"},
	} {
		rec := h.do("GET", functionURL(sha, name, "two"), nil)
		body := rec.Body.String()
		for _, snippet := range snippets {
			if rec.Code != http.StatusOK || !strings.Contains(body, snippet) || strings.Contains(body, "<img") {
				t.Errorf("%s: missing %q or unsafe HTML in status %d", name, snippet, rec.Code)
			}
		}
	}
}

func TestTruncatedELFStatusPreservesFunctionView(t *testing.T) {
	h := newHarness(t, fakeStore{functions: []storage.Function{
		{Name: "FUN_401000", Code: "void FUN_401000(void) {}", SymbolSource: "truncated_elf"},
	}}, nil)
	h.signIn(t)
	for _, path := range []string{"/payload/" + sha, functionURL(sha, "FUN_401000", "")} {
		rec := h.do("GET", path, nil)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, "Truncated ELF capture — ELF data extends past EOF; partial decompilation only.") ||
			!strings.Contains(body, "FUN_401000") || strings.Contains(body, "Recovered Go symbol") {
			t.Errorf("unexpected truncated capture response for %s: %d %s", path, rec.Code, body)
		}
	}
}

func TestTruncatedELFFallbackSummary(t *testing.T) {
	h := newHarness(t, fakeStore{summary: pipeline.TruncatedELFSummaryPrefix + "void FUN_401000(void)\n{\n}\n"}, nil)
	h.signIn(t)
	rec := h.do("GET", functionURL(sha, "FUN_401000", ""), nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "partial decompilation only.") ||
		!strings.Contains(body, `class="tok-type">void</span>`) || strings.Contains(body, "Recovered Go symbol") {
		t.Fatalf("fallback status or code missing: %d %s", rec.Code, body)
	}
}

func TestScriptListingSyntax(t *testing.T) {
	h := newHarness(t, fakeStore{fileType: "bash", summary: "# Header\nif true; then echo \"example\"; fi\n"}, nil)
	h.signIn(t)
	rec := h.do("GET", "/payload/"+sha, nil)
	for _, snippet := range []string{`class="tok-com"># Header</span>`, `class="tok-kw">then</span>`, `class="tok-str">&#34;example&#34;</span>`} {
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), snippet) {
			t.Errorf("missing %q in response %d", snippet, rec.Code)
		}
	}
}

func TestStoredTextFallback(t *testing.T) {
	h := newHarness(t, fakeStore{summary: "\nint main(void)\n\n{\n  return 0;\n}\n"}, nil)
	h.signIn(t)
	body := h.do("GET", "/payload/"+sha, nil).Body.String()
	if !strings.Contains(body, "reconstructed") || !strings.Contains(body, "name=main") {
		t.Fatalf("fallback: %s", body)
	}
}

func TestAsk(t *testing.T) {
	asker := &fakeAsker{}
	h := newHarness(t, fakeStore{functions: testFunctions}, asker)
	h.signIn(t)
	ask := func(name, question string) *httptest.ResponseRecorder {
		return h.do("POST", "/payload/"+sha+"/ask", url.Values{"name": {name}, "question": {question}})
	}
	rec := ask("helper", "what?")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "&lt;script&gt;") || strings.Contains(rec.Body.String(), "<script>") {
		t.Fatalf("ask = %d %s", rec.Code, rec.Body)
	}
	var input askInput
	if err := json.Unmarshal(asker.input, &input); err != nil {
		t.Fatal(err)
	}
	if input.Question != "what?" || len(input.Untrusted.Functions) != 1 || input.Untrusted.Functions[0].Name != "helper" || input.Untrusted.Functions[0].Callers[0] != "main" {
		t.Fatalf("input = %+v", input)
	}
	if rec := ask("", "overall?"); rec.Code != http.StatusOK || !strings.Contains(string(asker.input), `"function_names":["main","helper"]`) {
		t.Fatalf("binary ask = %d %s", rec.Code, asker.input)
	}
	if rec := ask("", strings.Repeat("q", maxQuestion+1)); rec.Code != http.StatusBadRequest {
		t.Fatalf("long question = %d", rec.Code)
	}
	asker.err = pipeline.ErrTokenBudget
	if rec := ask("", "again"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("budget = %d", rec.Code)
	}
	asker.err = errors.New("upstream detail")
	if rec := ask("", "again"); rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "upstream detail") {
		t.Fatalf("provider error = %d", rec.Code)
	}
}

func TestAskInputBounded(t *testing.T) {
	functions := make([]storage.Function, 1000)
	for i := range functions {
		functions[i] = storage.Function{Name: strings.Repeat("\x01", 200), Code: strings.Repeat("\x01é", 100_000)}
	}
	payload := &storage.PayloadDetail{Payload: storage.Payload{SHA256: sha}, DecompiledSummary: functions[0].Code}
	for _, c := range []struct {
		functions []storage.Function
		selected  *storage.Function
	}{{functions, &functions[0]}, {functions, nil}, {nil, nil}} {
		input, _, err := buildAskInput("q", payload, c.functions, c.selected, selection{Lines: "900", Code: functions[0].Code[:maxSelection]})
		if err != nil || len(input) > maxContextBytes {
			t.Fatalf("len = %d, %v", len(input), err)
		}
	}
}

func TestGrafanaAuth(t *testing.T) {
	grafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, password, _ := r.BasicAuth()
		switch {
		case r.URL.Path != "/api/user" || password == "down":
			w.WriteHeader(http.StatusInternalServerError)
		case password == "right":
			_, _ = w.Write([]byte(`{"login":"daniel"}`))
		case password == "other":
			_, _ = w.Write([]byte(`{"login":"admin"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer grafana.Close()
	auth := GrafanaAuth{URL: grafana.URL}
	for password, want := range map[string]error{"right": nil, "wrong": errBadCredentials, "other": errBadCredentials} {
		if err := auth.Authenticate(context.Background(), "daniel", password); !errors.Is(err, want) {
			t.Errorf("%s: %v", password, err)
		}
	}
	if err := auth.Authenticate(context.Background(), "daniel", "down"); err == nil || errors.Is(err, errBadCredentials) {
		t.Errorf("outage: %v", err)
	}
}

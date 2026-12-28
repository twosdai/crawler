// Package browser serves the private, read-only malware browser.
package browser

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/select.js
var selectScript []byte

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"functionURL": functionURL,
	"sessionURL":  sessionURL,
	"symbolMethod": func(source string) string {
		if source == pipeline.TruncatedELF {
			return ""
		}
		return strings.TrimPrefix(source, pipeline.TruncatedELF+": ")
	},
}).ParseFS(templateFS, "templates/*.html"))

const (
	payloadsPerPage = 500
	maxSessionFiles = 200
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Store is the read-only data the browser needs. It has no access to raw samples.
type Store interface {
	ListPayloads(ctx context.Context, limit, offset int) ([]storage.PayloadSummary, error)
	GetPayload(context.Context, string) (*storage.PayloadDetail, error)
	PayloadFunctions(context.Context, string) ([]storage.Function, error)
	ListSessions(ctx context.Context, limit, offset int) ([]storage.SessionSummary, error)
	SessionFiles(ctx context.Context, attackID string, limit, offset int) ([]storage.PayloadSummary, error)
	GetAttack(context.Context, string) (*storage.Attack, error)
	GetAttackTimeline(context.Context, string) ([]storage.TimelineEvent, error)
}

type Config struct {
	Store Store
	Auth  Authenticator
	// Asker is nil when AI questions are not configured.
	Asker       Asker
	Annotations AnnotationStore
	Model       string
	User        string
	Logger      *slog.Logger
	Now         func() time.Time
}

type server struct {
	Config
	sessions sessions
	throttle *throttle
}

type link struct{ Name, URL string }

// segment is a run of code; URL links a reference to another function.
type segment struct{ Text, URL, Class string }

type page struct {
	Title, Error                   string
	LoggedIn, AIEnabled            bool
	Model, Query, Question, Answer string
	Payloads                       []storage.PayloadSummary
	Payload                        *storage.PayloadDetail
	Functions                      []storage.Function
	FunctionRows                   []functionRow
	Filter                         string
	Total                          int
	PrevPage, NextPage             int
	Reconstructed                  bool
	TruncatedELF                   bool
	Selected                       *storage.Function
	Code                           []codeLine
	Sessions                       []storage.SessionSummary
	Session                        string
	SessionFiles                   []storage.PayloadSummary
	Transfers                      []storage.TimelineEvent
	Archive                        []archiveFile
	File                           string
	SelectedCode, SelectedLines    string
	Quoted                         selection
	Callees, Callers               []link
	Highlights                     functionHighlights
	Annotation                     *storage.FunctionAnnotation
	CanAnnotate                    bool
	AnnotationError                string
}

func functionURL(sha, name, session string) string {
	query := url.Values{"name": {name}}
	if session != "" {
		query.Set("session", session)
	}
	return "/payload/" + sha + "/function?" + query.Encode()
}

func sessionURL(id string) string { return "/session/" + url.PathEscape(id) }

// NewHandler builds the browser's routes. Everything but login requires a session.
func NewHandler(cfg Config) (http.Handler, error) {
	if cfg.Store == nil || cfg.Auth == nil || cfg.User == "" {
		return nil, errors.New("browser requires a store, an authenticator and a user")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &server{Config: cfg, sessions: newSessions(cfg.Now),
		throttle: &throttle{failures: map[string][]time.Time{}, now: cfg.Now}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		s.render(w, http.StatusOK, "login.html", page{Title: "Sign in"})
	})
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /static/select.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(selectScript)
	})
	mux.HandleFunc("GET /{$}", s.private(s.list))
	mux.HandleFunc("GET /sessions", s.private(s.sessionList))
	mux.HandleFunc("GET /session/{id}", s.private(s.session))
	mux.HandleFunc("GET /payload/{sha}", s.private(s.payload))
	mux.HandleFunc("GET /payload/{sha}/function", s.private(s.function))
	mux.HandleFunc("POST /payload/{sha}/ask", s.private(s.ask))
	mux.HandleFunc("POST /payload/{sha}/annotate", s.private(s.annotate))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if r.Method == http.MethodPost {
			if !sameOrigin(r) {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func (s *server) private(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sessions.valid(r, s.User) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

func (s *server) render(w http.ResponseWriter, status int, name string, data page) {
	data.AIEnabled, data.Model = s.Asker != nil, s.Model
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		s.Logger.Error("render page", "page", name, "error", err)
	}
}

func (s *server) fail(w http.ResponseWriter, err error) {
	status, message := http.StatusInternalServerError, "the request could not be completed"
	if errors.Is(err, storage.ErrNotFound) {
		status, message = http.StatusNotFound, "not found"
	} else {
		s.Logger.Error("browser request failed", "error", err)
	}
	s.render(w, status, "error.html", page{Title: "Error", Error: message, LoggedIn: true})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, message string) {
		s.render(w, status, "login.html", page{Title: "Sign in", Error: message})
	}
	client := clientAddress(r)
	if !s.throttle.attempt(client) {
		refuse(http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}
	user, password := r.PostFormValue("user"), r.PostFormValue("password")
	err := errBadCredentials
	if user == s.User && password != "" {
		err = s.Auth.Authenticate(r.Context(), user, password)
	}
	switch {
	case errors.Is(err, errBadCredentials):
		s.Logger.Warn("failed login", "client", client)
		refuse(http.StatusUnauthorized, errBadCredentials.Error())
	case err != nil:
		s.Logger.Error("login check failed", "error", err)
		refuse(http.StatusBadGateway, "the login service is unavailable")
	default:
		s.throttle.succeeded(client)
		http.SetCookie(w, s.sessions.issue(user))
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

func (s *server) list(w http.ResponseWriter, r *http.Request) {
	number := pageNumber(r)
	// One extra row shows whether there is a next page.
	payloads, err := s.Store.ListPayloads(r.Context(), payloadsPerPage+1, (number-1)*payloadsPerPage)
	if err != nil {
		s.fail(w, err)
		return
	}
	data := page{Title: "Captured payloads", LoggedIn: true, PrevPage: number - 1}
	if len(payloads) > payloadsPerPage {
		payloads, data.NextPage = payloads[:payloadsPerPage], number+1
	}
	data.Payloads = payloads
	s.render(w, http.StatusOK, "list.html", data)
}

func pageNumber(r *http.Request) int {
	number, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || number < 1 || number > math.MaxInt32 {
		return 1
	}
	return number
}

func (s *server) sessionList(w http.ResponseWriter, r *http.Request) {
	number := pageNumber(r)
	sessions, err := s.Store.ListSessions(r.Context(), payloadsPerPage+1, (number-1)*payloadsPerPage)
	if err != nil {
		s.fail(w, err)
		return
	}
	data := page{Title: "Sessions", LoggedIn: true, PrevPage: number - 1}
	if len(sessions) > payloadsPerPage {
		sessions, data.NextPage = sessions[:payloadsPerPage], number+1
	}
	data.Sessions = sessions
	s.render(w, http.StatusOK, "sessions.html", data)
}

func (s *server) session(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	attack, err := s.Store.GetAttack(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	number := pageNumber(r)
	files, err := s.Store.SessionFiles(r.Context(), attack.ID, maxSessionFiles+1, (number-1)*maxSessionFiles)
	if err != nil {
		s.fail(w, err)
		return
	}
	events, err := s.Store.GetAttackTimeline(r.Context(), attack.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	data := page{Title: "Session " + attack.ID, LoggedIn: true, Session: attack.ID, PrevPage: number - 1}
	if len(files) > maxSessionFiles {
		files, data.NextPage = files[:maxSessionFiles], number+1
	}
	data.SessionFiles = files
	for _, event := range events {
		if event.Kind == "file_download" || event.Kind == "file_upload" {
			data.Transfers = append(data.Transfers, event)
		}
	}
	s.render(w, http.StatusOK, "session.html", data)
}

// loadSession fills the file panel from the requested session of this payload,
// defaulting to its most recent one.
func (s *server) loadSession(r *http.Request, data *page) error {
	attacks := data.Payload.Attacks
	if len(attacks) == 0 {
		return nil
	}
	data.Session = attacks[0].ID
	if wanted := r.FormValue("session"); slices.ContainsFunc(attacks, func(a storage.Attack) bool { return a.ID == wanted }) {
		data.Session = wanted
	}
	var err error
	data.SessionFiles, err = s.Store.SessionFiles(r.Context(), data.Session, maxSessionFiles, 0)
	return err
}

func (s *server) load(r *http.Request) (page, error) {
	sha := r.PathValue("sha")
	if !digestPattern.MatchString(sha) {
		return page{}, storage.ErrNotFound
	}
	payload, err := s.Store.GetPayload(r.Context(), sha)
	if err != nil {
		return page{}, err
	}
	functions, err := s.Store.PayloadFunctions(r.Context(), sha)
	if err != nil {
		return page{}, err
	}
	data := page{Title: sha[:12], LoggedIn: true, Payload: payload, Functions: functions}
	data.TruncatedELF = slices.ContainsFunc(functions, func(f storage.Function) bool {
		return f.SymbolSource == pipeline.TruncatedELF || strings.HasPrefix(f.SymbolSource, pipeline.TruncatedELF+": ")
	})
	if summary, ok := strings.CutPrefix(payload.DecompiledSummary, pipeline.TruncatedELFSummaryPrefix); payload.FileType == "elf" && ok {
		payloadCopy := *payload
		payloadCopy.DecompiledSummary = summary
		payload = &payloadCopy
		data.Payload, data.TruncatedELF = payload, true
	}
	if len(functions) == 0 && slices.Contains([]string{"elf", "pe", "macho"}, payload.FileType) {
		data.Functions = pipeline.ParseDecompiledC(payload.DecompiledSummary)
		data.Reconstructed = len(data.Functions) > 0
	}
	data.Total = len(data.Functions)
	if err := s.loadSession(r, &data); err != nil {
		return page{}, err
	}
	if data.Total == 0 {
		data.selectListing(r.FormValue("file"))
	}
	return data, nil
}

func (s *server) payload(w http.ResponseWriter, r *http.Request) {
	data, err := s.load(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	data.Query = strings.TrimSpace(r.URL.Query().Get("q"))
	data.Filter = r.URL.Query().Get("filter")
	s.renderPayload(w, http.StatusOK, data)
}

func (s *server) renderPayload(w http.ResponseWriter, status int, data page) {
	index := functionIndex(data.Functions)
	query := strings.ToLower(data.Query)
	for _, f := range data.Functions {
		if query != "" &&
			!strings.Contains(strings.ToLower(f.Name), query) &&
			!strings.Contains(strings.ToLower(f.Address), query) &&
			!strings.Contains(strings.ToLower(f.RecoveredName), query) &&
			!strings.Contains(strings.ToLower(f.Package), query) {
			continue
		}
		highlights := highlightFunction(f, index, data.Payload.FileType)
		if highlights.matches(data.Filter) {
			data.FunctionRows = append(data.FunctionRows, functionRow{f, highlights})
		}
	}
	slices.SortStableFunc(data.FunctionRows, func(a, b functionRow) int {
		if (a.Highlights.entry != "") != (b.Highlights.entry != "") {
			if a.Highlights.entry != "" {
				return -1
			}
			return 1
		}
		return b.Highlights.count() - a.Highlights.count()
	})
	s.render(w, status, "payload.html", data)
}

// selectFunction fills the function view for name and reports whether it exists.
func selectFunction(data *page, name string) bool {
	index := slices.IndexFunc(data.Functions, func(f storage.Function) bool { return f.Name == name })
	if index < 0 {
		return false
	}
	selected, sha := data.Functions[index], data.Payload.SHA256
	data.Selected, data.Title = &selected, selected.Name
	urls := make(map[string]string, len(data.Functions))
	for _, f := range data.Functions {
		urls[f.Name] = functionURL(sha, f.Name, data.Session)
	}
	for _, callee := range selected.Callees {
		data.Callees = append(data.Callees, link{callee, urls[callee]})
	}
	for _, caller := range callers(data.Functions, name) {
		data.Callers = append(data.Callers, link{caller, urls[caller]})
	}
	data.Highlights = highlightFunction(selected, functionIndex(data.Functions), data.Payload.FileType)
	data.Code = numberLines(highlightCode(selected.Code, data.Payload.FileType, name, urls))
	return true
}

func (s *server) function(w http.ResponseWriter, r *http.Request) {
	data, err := s.load(r)
	if err == nil && !selectFunction(&data, r.URL.Query().Get("name")) {
		err = storage.ErrNotFound
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	_, key := annotationInput(data.Selected, s.Model)
	if err := s.loadAnnotation(r.Context(), &data, key); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, "function.html", data)
}

func (s *server) ask(w http.ResponseWriter, r *http.Request) {
	data, err := s.load(r)
	name := r.PostFormValue("name")
	if err == nil && name != "" && !selectFunction(&data, name) {
		err = storage.ErrNotFound
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	data.Question = strings.TrimSpace(r.PostFormValue("question"))
	chosen := parseSelection(r.PostFormValue("selected_code"), r.PostFormValue("selected_lines"))
	data.SelectedCode, data.SelectedLines = chosen.Code, chosen.Lines
	status := http.StatusOK
	switch {
	case s.Asker == nil:
		status, data.Error = http.StatusServiceUnavailable, "AI questions are not configured"
	case len(chosen.Code) > maxSelection:
		data.SelectedCode, data.SelectedLines = "", ""
		status, data.Error = http.StatusBadRequest, "the selection is too large; highlight at most 4096 bytes"
	case data.Question == "" || len(data.Question) > maxQuestion:
		status, data.Error = http.StatusBadRequest, "enter a question of at most 1000 bytes"
	default:
		var input []byte
		payload := *data.Payload
		if data.File != "" {
			payload.DecompiledSummary = data.listing()
		}
		if input, data.Quoted, err = buildAskInput(data.Question, &payload, data.Functions, data.Selected, chosen); err == nil {
			data.Answer, err = s.Asker.CompleteText(r.Context(), askInstructions, input, maxAnswerTokens)
		}
		if errors.Is(err, pipeline.ErrTokenBudget) {
			status, data.Error = http.StatusTooManyRequests, "the daily AI token cap is used up; it resets at 00:00 UTC"
		} else if err != nil {
			s.Logger.Error("AI question failed", "error", err)
			status, data.Error = http.StatusBadGateway, "the AI provider request failed"
		}
	}
	if data.Selected == nil {
		s.renderPayload(w, status, data)
		return
	}
	_, key := annotationInput(data.Selected, s.Model)
	if err := s.loadAnnotation(r.Context(), &data, key); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, status, "function.html", data)
}

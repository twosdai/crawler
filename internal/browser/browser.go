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

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"functionURL": functionURL,
}).ParseFS(templateFS, "templates/*.html"))

const payloadsPerPage = 500

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Store is the read-only data the browser needs. It has no access to raw samples.
type Store interface {
	ListPayloads(ctx context.Context, limit, offset int) ([]storage.PayloadSummary, error)
	GetPayload(context.Context, string) (*storage.PayloadDetail, error)
	PayloadFunctions(context.Context, string) ([]storage.Function, error)
}

type Config struct {
	Store Store
	Auth  Authenticator
	// Asker is nil when AI questions are not configured.
	Asker  Asker
	Model  string
	User   string
	Logger *slog.Logger
	Now    func() time.Time
}

type server struct {
	Config
	sessions sessions
	throttle *throttle
}

type link struct{ Name, URL string }

// segment is a run of code; URL links a reference to another function.
type segment struct{ Text, URL string }

type page struct {
	Title, Error                   string
	LoggedIn, AIEnabled            bool
	Model, Query, Question, Answer string
	Payloads                       []storage.PayloadSummary
	Payload                        *storage.PayloadDetail
	Functions                      []storage.Function
	Total                          int
	PrevPage, NextPage             int
	Reconstructed                  bool
	Selected                       *storage.Function
	Code                           []segment
	Callees, Callers               []link
}

func functionURL(sha, name string) string {
	return "/payload/" + sha + "/function?" + url.Values{"name": {name}}.Encode()
}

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
	mux.HandleFunc("GET /{$}", s.private(s.list))
	mux.HandleFunc("GET /payload/{sha}", s.private(s.payload))
	mux.HandleFunc("GET /payload/{sha}/function", s.private(s.function))
	mux.HandleFunc("POST /payload/{sha}/ask", s.private(s.ask))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if r.Method == http.MethodPost {
			if !sameOrigin(r) {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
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
	number, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || number < 1 || number > math.MaxInt32 {
		number = 1
	}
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
	if len(functions) == 0 && slices.Contains([]string{"elf", "pe", "macho"}, payload.FileType) {
		data.Functions = pipeline.ParseDecompiledC(payload.DecompiledSummary)
		data.Reconstructed = len(data.Functions) > 0
	}
	data.Total = len(data.Functions)
	return data, nil
}

func (s *server) payload(w http.ResponseWriter, r *http.Request) {
	data, err := s.load(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	data.Query = strings.TrimSpace(r.URL.Query().Get("q"))
	s.renderPayload(w, http.StatusOK, data)
}

func (s *server) renderPayload(w http.ResponseWriter, status int, data page) {
	if query := strings.ToLower(data.Query); query != "" {
		data.Functions = slices.DeleteFunc(slices.Clone(data.Functions), func(f storage.Function) bool {
			return !strings.Contains(strings.ToLower(f.Name), query) && !strings.Contains(strings.ToLower(f.Address), query)
		})
	}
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
		urls[f.Name] = functionURL(sha, f.Name)
	}
	for _, callee := range selected.Callees {
		data.Callees = append(data.Callees, link{callee, urls[callee]})
	}
	for _, caller := range callers(data.Functions, name) {
		data.Callers = append(data.Callers, link{caller, urls[caller]})
	}
	data.Code = linkCode(selected.Code, name, urls)
	return true
}

var identifier = regexp.MustCompile(`[A-Za-z_~][A-Za-z0-9_]*`)

func linkCode(code, self string, urls map[string]string) []segment {
	var out []segment
	start := 0
	for _, at := range identifier.FindAllStringIndex(code, -1) {
		word := code[at[0]:at[1]]
		if target := urls[word]; target != "" && word != self {
			out = append(out, segment{Text: code[start:at[0]]}, segment{word, target})
			start = at[1]
		}
	}
	return append(out, segment{Text: code[start:]})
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
	status := http.StatusOK
	switch {
	case s.Asker == nil:
		status, data.Error = http.StatusServiceUnavailable, "AI questions are not configured"
	case data.Question == "" || len(data.Question) > maxQuestion:
		status, data.Error = http.StatusBadRequest, "enter a question of at most 1000 bytes"
	default:
		var input []byte
		if input, err = buildAskInput(data.Question, data.Payload, data.Functions, data.Selected); err == nil {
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
	s.render(w, status, "function.html", data)
}

package browser

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "crawler_browser"
	sessionTTL    = 12 * time.Hour
	failureWindow = 15 * time.Minute
	maxFailures   = 5
)

var errBadCredentials = errors.New("invalid username or password")

// Authenticator checks one username and password.
type Authenticator interface {
	Authenticate(ctx context.Context, user, password string) error
}

// GrafanaAuth validates credentials against Grafana's existing user accounts.
type GrafanaAuth struct {
	URL    string
	Client *http.Client
}

func (g GrafanaAuth) Authenticate(ctx context.Context, user, password string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(g.URL, "/")+"/api/user", nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(user, password)
	client := http.Client{Timeout: 10 * time.Second}
	if g.Client != nil {
		client = *g.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("grafana is unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return errBadCredentials
	}
	var account struct {
		Login string `json:"login"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&account) != nil {
		return errors.New("unexpected grafana response")
	}
	if account.Login != user {
		return errBadCredentials
	}
	return nil
}

type sessions struct {
	key []byte
	now func() time.Time
}

func newSessions(now func() time.Time) sessions {
	key := make([]byte, sha256.Size)
	_, _ = rand.Read(key)
	return sessions{key: key, now: now}
}

func (s sessions) sign(payload string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s sessions) issue(user string) *http.Cookie {
	payload := user + "|" + strconv.FormatInt(s.now().Add(sessionTTL).Unix(), 10)
	// The VPN-only listener is plain HTTP, like Grafana, so the cookie cannot be Secure.
	return &http.Cookie{Name: sessionCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + s.sign(payload),
		Path: "/", MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func (s sessions) valid(r *http.Request, user string) bool {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	encoded, signature, ok := strings.Cut(cookie.Value, ".")
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if !ok || err != nil || !hmac.Equal([]byte(signature), []byte(s.sign(string(payload)))) {
		return false
	}
	name, expiry, _ := strings.Cut(string(payload), "|")
	unix, err := strconv.ParseInt(expiry, 10, 64)
	return err == nil && name == user && s.now().Unix() < unix
}

// throttle limits failed logins per client address.
type throttle struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	now      func() time.Time
}

// attempt counts a login before it is checked, so parallel guesses cannot pass the limit.
func (t *throttle) attempt(client string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := t.now().Add(-failureWindow)
	for key, times := range t.failures {
		if !times[len(times)-1].After(cutoff) {
			delete(t.failures, key)
		}
	}
	recent := t.failures[client]
	for len(recent) > 0 && !recent[0].After(cutoff) {
		recent = recent[1:]
	}
	if len(recent) >= maxFailures {
		return false
	}
	t.failures[client] = append(recent, t.now())
	return true
}

func (t *throttle) succeeded(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.failures, client)
}

func clientAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

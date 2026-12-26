package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type APIKey struct {
	Name         string
	Hash         [sha256.Size]byte
	Scopes       []string
	RateLimitRPM int
}

type authorizedKey struct {
	hash      [sha256.Size]byte
	read, raw bool
	rpm       int
	bucket    tokenBucket
}

type tokenBucket struct {
	mu      sync.Mutex
	started bool
	last    time.Time
	tokens  float64
}

func (b *tokenBucket) take(now func() time.Time, rpm int) (allowed bool, remaining int, reset int64, retry int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	at := now()
	capacity := float64(rpm)
	if !b.started {
		b.tokens, b.last, b.started = capacity, at, true
	}
	if at.After(b.last) {
		b.tokens = min(capacity, b.tokens+at.Sub(b.last).Seconds()*capacity/60)
		b.last = at
	}
	allowed = b.tokens >= 1
	if allowed {
		b.tokens--
	}
	wait := time.Duration(math.Ceil((capacity - b.tokens) * 60 / capacity * float64(time.Second)))
	resetAt := b.last.Add(wait)
	reset = resetAt.Unix()
	if resetAt.Nanosecond() != 0 {
		reset++
	}
	if !allowed {
		next := b.last.Add(time.Duration(math.Ceil((1 - b.tokens) * 60 / capacity * float64(time.Second))))
		retry = max(1, int64(math.Ceil(next.Sub(at).Seconds())))
	}
	return allowed, int(b.tokens), reset, retry
}

type authorizer struct {
	keys []*authorizedKey
	now  func() time.Time
}

func newAuthorizer(cfg Config) authorizer {
	a := authorizer{now: cfg.Now}
	defaultRPM := cfg.RateLimitRPM
	if defaultRPM <= 0 {
		defaultRPM = 60
	}
	seen := make(map[[sha256.Size]byte]bool)
	for _, key := range cfg.Keys {
		if seen[key.Hash] {
			continue
		}
		seen[key.Hash] = true
		rpm := key.RateLimitRPM
		if rpm <= 0 {
			rpm = defaultRPM
		}
		a.keys = append(a.keys, &authorizedKey{
			hash: key.Hash, rpm: rpm, read: slices.Contains(key.Scopes, "read"),
			raw: slices.Contains(key.Scopes, "samples:raw"),
		})
	}
	return a
}

func (a authorizer) requestKey(r *http.Request) *authorizedKey {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		if key := a.authenticate(parts[1]); key != nil {
			return key
		}
	}
	return a.authenticate(r.Header.Get("X-API-Key"))
}

func (a authorizer) authenticate(secret string) *authorizedKey {
	if secret == "" {
		return nil
	}
	hash := sha256.Sum256([]byte(secret))
	var matched *authorizedKey
	for _, key := range a.keys {
		if subtle.ConstantTimeCompare(hash[:], key.hash[:]) == 1 {
			matched = key
		}
	}
	return matched
}

func (a authorizer) requireRead(next func(http.ResponseWriter, *http.Request, *authorizedKey)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		key := a.requestKey(r)
		if key == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "missing or invalid API key")
			return
		}
		allowed, remaining, reset, retry := key.bucket.take(a.now, key.rpm)
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(key.rpm))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset, 10))
		if !allowed {
			w.Header().Set("Retry-After", strconv.FormatInt(retry, 10))
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		if !key.read {
			writeError(w, http.StatusForbidden, "read scope required")
			return
		}
		next(w, r, key)
	}
}

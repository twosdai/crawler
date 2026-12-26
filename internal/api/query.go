package api

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/twosdai/crawler/internal/storage"
)

type queryHandler struct {
	store  storage.Store
	logger *slog.Logger
}

type queryError struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, queryError{Error: message})
}

func (h queryHandler) failed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	h.logger.ErrorContext(r.Context(), "query failed", "route", r.Pattern, "error", err)
	writeError(w, http.StatusInternalServerError, "query failed")
}

func parseRange(q url.Values) (from, to time.Time, err error) {
	parse := func(name string) (time.Time, error) {
		if !q.Has(name) {
			return time.Time{}, nil
		}
		value, err := time.Parse(time.RFC3339, q.Get(name))
		if err != nil || value.IsZero() {
			return time.Time{}, errors.New(name + " must be an RFC3339 timestamp")
		}
		return value.UTC(), nil
	}
	from, err = parse("from")
	if err != nil {
		return
	}
	to, err = parse("to")
	if err == nil && !from.IsZero() && !to.IsZero() && !from.Before(to) {
		err = errors.New("from must be before to")
	}
	return
}

func sha256Value(value string) (string, bool) {
	if len(value) != 64 {
		return "", false
	}
	_, err := hex.DecodeString(value)
	return strings.ToLower(value), err == nil
}

func parseAttackFilter(q url.Values) (storage.AttackFilter, error) {
	from, to, err := parseRange(q)
	f := storage.AttackFilter{From: from, To: to, Sensor: q.Get("sensor"), Region: q.Get("region"),
		Protocol: q.Get("protocol"), MITRE: q.Get("mitre"), Limit: 50}
	if err != nil {
		return f, err
	}
	if q.Has("src_ip") {
		addr, err := netip.ParseAddr(q.Get("src_ip"))
		if err != nil || addr.Zone() != "" {
			return f, errors.New("src_ip must be an IP address")
		}
		f.SourceIP = addr.String()
	}
	if q.Has("payload_sha256") {
		var ok bool
		f.PayloadSHA256, ok = sha256Value(q.Get("payload_sha256"))
		if !ok {
			return f, errors.New("payload_sha256 must be a 64-digit hexadecimal hash")
		}
	}
	if q.Has("asn") {
		asn, err := strconv.ParseUint(q.Get("asn"), 10, 32)
		if err != nil || asn == 0 {
			return f, errors.New("asn must be an integer between 1 and 4294967295")
		}
		f.ASN = int64(asn)
	}
	if q.Has("limit") {
		f.Limit, err = strconv.Atoi(q.Get("limit"))
		if err != nil || f.Limit < 1 || f.Limit > 500 {
			return f, errors.New("limit must be an integer between 1 and 500")
		}
	}
	if q.Has("offset") {
		f.Offset, err = strconv.Atoi(q.Get("offset"))
		if err != nil || f.Offset < 0 {
			return f, errors.New("offset must be a nonnegative integer")
		}
	}
	return f, nil
}

type attackPage struct {
	Attacks []storage.Attack `json:"attacks"`
	Total   int              `json:"total"`
	Limit   int              `json:"limit"`
	Offset  int              `json:"offset"`
}

func (h queryHandler) attacks(w http.ResponseWriter, r *http.Request, _ *authorizedKey) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid query string")
		return
	}
	f, err := parseAttackFilter(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	attacks, total, err := h.store.ListAttacks(r.Context(), f)
	if err != nil {
		h.failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, attackPage{Attacks: attacks, Total: total, Limit: f.Limit, Offset: f.Offset})
}

type timelineResponse struct {
	AttackID string                  `json:"attack_id"`
	Events   []storage.TimelineEvent `json:"events"`
}

func (h queryHandler) timeline(w http.ResponseWriter, r *http.Request, _ *authorizedKey) {
	id := r.PathValue("id")
	events, err := h.store.GetAttackTimeline(r.Context(), id)
	if err != nil {
		h.failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, timelineResponse{AttackID: id, Events: events})
}

func (h queryHandler) analysis(w http.ResponseWriter, r *http.Request, _ *authorizedKey) {
	analysis, err := h.store.GetAttackAnalysis(r.Context(), r.PathValue("id"))
	if err != nil {
		h.failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, analysis)
}

func (h queryHandler) payload(w http.ResponseWriter, r *http.Request, key *authorizedKey) {
	sha, ok := sha256Value(r.PathValue("sha256"))
	if !ok {
		writeError(w, http.StatusBadRequest, "sha256 must be a 64-digit hexadecimal hash")
		return
	}
	raw := false
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid query string")
		return
	}
	if q.Has("include_raw") {
		switch q.Get("include_raw") {
		case "true":
			raw = true
		case "false":
		default:
			writeError(w, http.StatusBadRequest, "include_raw must be true or false")
			return
		}
	}
	if raw && !key.raw {
		writeError(w, http.StatusForbidden, "samples:raw scope required")
		return
	}
	payload, err := h.store.GetPayload(r.Context(), sha)
	if err != nil {
		h.failed(w, r, err)
		return
	}
	result := *payload
	if !raw {
		result.RawObjectKey = ""
	}
	writeJSON(w, http.StatusOK, result)
}

func (h queryHandler) trends(w http.ResponseWriter, r *http.Request, _ *authorizedKey) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid query string")
		return
	}
	from, to, err := parseRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bucket := time.Hour
	if q.Has("bucket") {
		switch q.Get("bucket") {
		case "1h":
		case "6h":
			bucket = 6 * time.Hour
		case "24h":
			bucket = 24 * time.Hour
		default:
			writeError(w, http.StatusBadRequest, "bucket must be 1h, 6h or 24h")
			return
		}
	}
	report, err := h.store.GetTrends(r.Context(), storage.TrendsFilter{From: from, To: to, Bucket: bucket})
	if err != nil {
		h.failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

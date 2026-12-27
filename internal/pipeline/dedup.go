package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"sync"
)

// NormalizeCommand canonicalizes whitespace and trailing separators for botnet wave deduplication.
func NormalizeCommand(cmd string) string {
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) == 0 {
		return ""
	}
	joined := strings.Join(fields, " ")
	return strings.TrimSpace(strings.TrimRight(joined, ";"))
}

// NormalizeCommands normalizes each command and drops empty entries.
func NormalizeCommands(commands []string) []string {
	out := make([]string, 0, len(commands))
	for _, c := range commands {
		if norm := NormalizeCommand(c); norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

// NormalizedCommandSequenceHash computes a deterministic SHA-256 hash over normalized commands.
func NormalizedCommandSequenceHash(commands []string) [sha256.Size]byte {
	return CommandSequenceHash(NormalizeCommands(commands))
}

// SessionDedupKey combines normalized commands and sorted payload SHA-256s so repeat commands
// delivering a different payload trigger a fresh AI analysis instead of reusing a stale verdict.
func SessionDedupKey(commands []string, payloadSHAs []string) [sha256.Size]byte {
	normCmds := NormalizeCommands(commands)
	if len(payloadSHAs) == 0 {
		return CommandSequenceHash(normCmds)
	}
	shas := make([]string, 0, len(payloadSHAs))
	seen := make(map[string]struct{}, len(payloadSHAs))
	for _, s := range payloadSHAs {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			shas = append(shas, s)
		}
	}
	sort.Strings(shas)
	tokens := make([]string, 0, len(normCmds)+1+len(shas))
	tokens = append(tokens, normCmds...)
	tokens = append(tokens, "\x00payloads")
	tokens = append(tokens, shas...)
	return CommandSequenceHash(tokens)
}

// CachedSessionAnalysis holds a previously computed AI analysis keyed by command-sequence hash.
type CachedSessionAnalysis struct {
	CommandHashHex     string          `json:"command_hash_hex"`
	CanonicalSessionID string          `json:"canonical_session_id"`
	LinkedSessions     []string        `json:"linked_sessions"`
	PayloadSHAs        []string        `json:"payload_shas,omitempty"`
	AnalysisJSON       json.RawMessage `json:"analysis_json"`
}

// CachedPayloadAnalysis holds a previously computed static/decompilation analysis keyed by payload SHA-256.
type CachedPayloadAnalysis struct {
	SHA256         string          `json:"sha256"`
	SeenInSessions []string        `json:"seen_in_sessions"`
	AnalysisJSON   json.RawMessage `json:"analysis_json"`
}

// DedupStore indexes command-sequence hashes and payload SHA-256s so repeat botnet waves reuse prior analyses.
type DedupStore interface {
	Deduplicator
	LookupSession(ctx context.Context, sequenceHash [sha256.Size]byte) (*CachedSessionAnalysis, bool, error)
	StoreSession(ctx context.Context, sequenceHash [sha256.Size]byte, entry CachedSessionAnalysis) error
	LinkSession(ctx context.Context, sequenceHash [sha256.Size]byte, sessionID string) error

	LookupPayload(ctx context.Context, sha256Hex string) (*CachedPayloadAnalysis, bool, error)
	StorePayload(ctx context.Context, entry CachedPayloadAnalysis) error
	LinkPayloadSession(ctx context.Context, sha256Hex, sessionID string) error
}

// MemoryDedupStore is a thread-safe in-memory DedupStore for local runs and unit tests.
type MemoryDedupStore struct {
	mu       sync.RWMutex
	sessions map[[sha256.Size]byte]*CachedSessionAnalysis
	payloads map[string]*CachedPayloadAnalysis
}

// NewMemoryDedupStore creates an empty MemoryDedupStore.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{
		sessions: make(map[[sha256.Size]byte]*CachedSessionAnalysis),
		payloads: make(map[string]*CachedPayloadAnalysis),
	}
}

// IsDuplicate implements Deduplicator for command-sequence hashes.
func (m *MemoryDedupStore) IsDuplicate(ctx context.Context, sequenceHash [sha256.Size]byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.sessions[sequenceHash]
	return ok, nil
}

// LookupSession retrieves a cached session analysis by command-sequence hash.
func (m *MemoryDedupStore) LookupSession(ctx context.Context, sequenceHash [sha256.Size]byte) (*CachedSessionAnalysis, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.sessions[sequenceHash]
	if !ok {
		return nil, false, nil
	}
	cp := cloneSessionCache(entry)
	return &cp, true, nil
}

// StoreSession saves a new canonical session analysis.
func (m *MemoryDedupStore) StoreSession(ctx context.Context, sequenceHash [sha256.Size]byte, entry CachedSessionAnalysis) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if entry.CommandHashHex == "" {
		entry.CommandHashHex = hex.EncodeToString(sequenceHash[:])
	}
	cp := cloneSessionCache(&entry)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sequenceHash] = &cp
	return nil
}

// LinkSession records that another session matched an existing command-sequence hash.
func (m *MemoryDedupStore) LinkSession(ctx context.Context, sequenceHash [sha256.Size]byte, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.sessions[sequenceHash]
	if !ok {
		return nil
	}
	if sessionID != "" && !containsString(entry.LinkedSessions, sessionID) {
		entry.LinkedSessions = append(entry.LinkedSessions, sessionID)
	}
	return nil
}

// LookupPayload retrieves a cached payload analysis by SHA-256 hex digest.
func (m *MemoryDedupStore) LookupPayload(ctx context.Context, sha256Hex string) (*CachedPayloadAnalysis, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	key := strings.ToLower(strings.TrimSpace(sha256Hex))
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.payloads[key]
	if !ok {
		return nil, false, nil
	}
	cp := clonePayloadCache(entry)
	return &cp, true, nil
}

// StorePayload saves a static/decompilation payload analysis keyed by SHA-256.
func (m *MemoryDedupStore) StorePayload(ctx context.Context, entry CachedPayloadAnalysis) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
	cp := clonePayloadCache(&entry)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.payloads[entry.SHA256] = &cp
	return nil
}

// LinkPayloadSession records that a payload SHA-256 was observed in sessionID.
func (m *MemoryDedupStore) LinkPayloadSession(ctx context.Context, sha256Hex, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := strings.ToLower(strings.TrimSpace(sha256Hex))
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.payloads[key]
	if !ok {
		return nil
	}
	if sessionID != "" && !containsString(entry.SeenInSessions, sessionID) {
		entry.SeenInSessions = append(entry.SeenInSessions, sessionID)
	}
	return nil
}

func cloneSessionCache(in *CachedSessionAnalysis) CachedSessionAnalysis {
	out := *in
	if len(in.LinkedSessions) > 0 {
		out.LinkedSessions = append([]string(nil), in.LinkedSessions...)
	}
	if len(in.PayloadSHAs) > 0 {
		out.PayloadSHAs = append([]string(nil), in.PayloadSHAs...)
	}
	if len(in.AnalysisJSON) > 0 {
		out.AnalysisJSON = append(json.RawMessage(nil), in.AnalysisJSON...)
	}
	return out
}

func clonePayloadCache(in *CachedPayloadAnalysis) CachedPayloadAnalysis {
	out := *in
	if len(in.SeenInSessions) > 0 {
		out.SeenInSessions = append([]string(nil), in.SeenInSessions...)
	}
	if len(in.AnalysisJSON) > 0 {
		out.AnalysisJSON = append(json.RawMessage(nil), in.AnalysisJSON...)
	}
	return out
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

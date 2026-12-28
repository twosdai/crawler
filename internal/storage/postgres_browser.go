package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func writeFunctions(ctx context.Context, tx *sql.Tx, sha string, functions []Function) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM payload_functions WHERE payload_sha256 = $1", sha); err != nil {
		return fmt.Errorf("clear payload functions: %w", err)
	}
	for i, f := range functions {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO payload_functions (payload_sha256, ordinal, name, address, callees, code,
				recovered_name, package_name, source_file, source_line, standard_library, symbol_source)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT DO NOTHING`,
			sha, i, f.Name, f.Address, textArray(f.Callees), f.Code,
			f.RecoveredName, f.Package, f.SourceFile, f.SourceLine, f.StandardLibrary, f.SymbolSource); err != nil {
			return fmt.Errorf("save payload function: %w", err)
		}
	}
	return nil
}

// SavePayloadFunctions replaces the function index of an existing payload.
func (s *PostgresStore) SavePayloadFunctions(ctx context.Context, sha string, functions []Function) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := writeFunctions(ctx, tx, sha, functions); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) PayloadFunctions(ctx context.Context, sha string) ([]Function, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, address, to_json(callees), code,
		recovered_name, package_name, source_file, source_line, standard_library, symbol_source
		FROM payload_functions WHERE payload_sha256 = $1 ORDER BY ordinal`, sha)
	if err != nil {
		return nil, fmt.Errorf("list payload functions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var functions []Function
	for rows.Next() {
		var f Function
		var callees []byte
		if err := rows.Scan(&f.Name, &f.Address, &callees, &f.Code,
			&f.RecoveredName, &f.Package, &f.SourceFile, &f.SourceLine, &f.StandardLibrary, &f.SymbolSource); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(callees, &f.Callees); err != nil {
			return nil, err
		}
		functions = append(functions, f)
	}
	return functions, rows.Err()
}

func (s *PostgresStore) GetFunctionAnnotation(ctx context.Context, sha, key string) (*FunctionAnnotation, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT annotation FROM function_annotations
		WHERE payload_sha256 = $1 AND prompt_key = $2`, sha, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load function annotation: %w", err)
	}
	var annotation FunctionAnnotation
	if err := json.Unmarshal(raw, &annotation); err != nil {
		return nil, err
	}
	return &annotation, nil
}

func (s *PostgresStore) SaveFunctionAnnotation(ctx context.Context, sha, key string, annotation FunctionAnnotation) error {
	raw, err := json.Marshal(annotation)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO function_annotations (payload_sha256, prompt_key, annotation)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, sha, key, string(raw))
	return err
}

const payloadSummaryQuery = `
		SELECT p.sha256, p.size_bytes, p.file_type, to_json(p.yara_hits), p.decompiled_summary <> '',
			(SELECT count(*) FROM payload_functions f WHERE f.payload_sha256 = p.sha256),
			(SELECT max(a.started_at) FROM attack_payloads ap JOIN attack_ids a ON a.id = ap.attack_id
				WHERE ap.payload_sha256 = p.sha256) AS last_seen
		FROM payloads p`

// ListPayloads returns captured payloads, decompiled ones first, newest first.
func (s *PostgresStore) ListPayloads(ctx context.Context, limit, offset int) ([]PayloadSummary, error) {
	return s.payloadSummaries(ctx, payloadSummaryQuery+`
		ORDER BY (p.file_type IN ('elf', 'pe', 'macho', 'java_jar') AND p.decompiled_summary <> '') DESC,
			last_seen DESC NULLS LAST, p.sha256
		LIMIT $1 OFFSET $2`, limit, offset)
}

// SessionFiles returns the files captured in one attack session.
func (s *PostgresStore) SessionFiles(ctx context.Context, attackID string, limit, offset int) ([]PayloadSummary, error) {
	return s.payloadSummaries(ctx, payloadSummaryQuery+`
		JOIN attack_payloads sf ON sf.payload_sha256 = p.sha256 AND sf.attack_id = $1
		ORDER BY p.file_type, p.sha256 LIMIT $2 OFFSET $3`, attackID, limit, offset)
}

func (s *PostgresStore) payloadSummaries(ctx context.Context, query string, args ...any) ([]PayloadSummary, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list payloads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var payloads []PayloadSummary
	for rows.Next() {
		var p PayloadSummary
		var hits []byte
		var seen sql.NullTime
		if err := rows.Scan(&p.SHA256, &p.SizeBytes, &p.FileType, &hits, &p.Decompiled, &p.FunctionCount, &seen); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(hits, &p.YARAHits); err != nil {
			return nil, err
		}
		p.LastSeen = seen.Time
		payloads = append(payloads, p)
	}
	return payloads, rows.Err()
}

// ListSessions returns attack sessions that captured files, newest first.
func (s *PostgresStore) ListSessions(ctx context.Context, limit, offset int) ([]SessionSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.id, a.started_at, a.protocol, host(a.src_ip), count(*)
		FROM attacks a JOIN attack_payloads ap ON ap.attack_id = a.id
		GROUP BY a.id, a.started_at, a.protocol, a.src_ip
		ORDER BY a.started_at DESC, a.id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var sessions []SessionSummary
	for rows.Next() {
		var v SessionSummary
		if err := rows.Scan(&v.ID, &v.StartedAt, &v.Protocol, &v.SourceIP, &v.FileCount); err != nil {
			return nil, err
		}
		sessions = append(sessions, v)
	}
	return sessions, rows.Err()
}

// PayloadsWithoutFunctions lists native binaries that have no function index.
func (s *PostgresStore) PayloadsWithoutFunctions(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.sha256 FROM payloads p WHERE p.file_type IN ('elf', 'pe', 'macho')
		AND NOT EXISTS (SELECT 1 FROM payload_functions f WHERE f.payload_sha256 = p.sha256)
		ORDER BY p.sha256`)
	if err != nil {
		return nil, fmt.Errorf("list payloads without functions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var hashes []string
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, err
		}
		hashes = append(hashes, sha)
	}
	return hashes, rows.Err()
}

// NativePayloadByPrefix resolves an explicit re-analysis target, including indexed payloads.
func (s *PostgresStore) NativePayloadByPrefix(ctx context.Context, prefix string) (string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT sha256 FROM payloads WHERE file_type IN ('elf', 'pe', 'macho')
		AND starts_with(sha256, $1) ORDER BY sha256 LIMIT 2`, prefix)
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	var sha string
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return "", err
		}
		return "", ErrNotFound
	}
	if err := rows.Scan(&sha); err != nil {
		return "", err
	}
	if rows.Next() {
		return "", fmt.Errorf("payload hash prefix %q is ambiguous; pass the full SHA-256", prefix)
	}
	return sha, rows.Err()
}

// TokenLedger persists a daily AI token budget for one service.
type TokenLedger struct {
	db    *sql.DB
	scope string
}

func (s *PostgresStore) TokenLedger(scope string) TokenLedger {
	return TokenLedger{db: s.db, scope: scope}
}

// Reserve atomically adds tokens to the day's usage unless that would exceed limit.
func (l TokenLedger) Reserve(ctx context.Context, day time.Time, tokens, limit int64) (bool, error) {
	if tokens > limit {
		return false, nil
	}
	var used int64
	err := l.db.QueryRowContext(ctx, `
		INSERT INTO ai_usage (scope, day, tokens) VALUES ($1, $2, $3)
		ON CONFLICT (scope, day) DO UPDATE SET tokens = ai_usage.tokens + EXCLUDED.tokens
		WHERE ai_usage.tokens <= $4::bigint - EXCLUDED.tokens
		RETURNING tokens`, l.scope, day.UTC().Format(time.DateOnly), tokens, limit).Scan(&used)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reserve AI tokens: %w", err)
	}
	return true, nil
}

// Adjust corrects a reservation once the provider reports actual usage.
func (l TokenLedger) Adjust(ctx context.Context, day time.Time, delta int64) error {
	_, err := l.db.ExecContext(ctx, `UPDATE ai_usage SET tokens = GREATEST(0, tokens + $3::bigint)
		WHERE scope = $1 AND day = $2`, l.scope, day.UTC().Format(time.DateOnly), delta)
	return err
}

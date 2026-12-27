package pipeline

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type PostgresDedupStore struct {
	db *sql.DB
}

var _ DedupStore = (*PostgresDedupStore)(nil)

func NewPostgresDedupStore(db *sql.DB) *PostgresDedupStore {
	return &PostgresDedupStore{db: db}
}

func (s *PostgresDedupStore) IsDuplicate(ctx context.Context, hash [sha256.Size]byte) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pipeline_dedup WHERE hash = $1)", hex.EncodeToString(hash[:])).Scan(&found)
	return found, err
}

func (s *PostgresDedupStore) LookupSession(ctx context.Context, hash [sha256.Size]byte) (*CachedSessionAnalysis, bool, error) {
	return lookupDedup[CachedSessionAnalysis](ctx, s.db, "SELECT report_json FROM pipeline_dedup WHERE hash = $1", hex.EncodeToString(hash[:]))
}

func (s *PostgresDedupStore) StoreSession(ctx context.Context, hash [sha256.Size]byte, entry CachedSessionAnalysis) error {
	key := hex.EncodeToString(hash[:])
	if entry.CommandHashHex == "" {
		entry.CommandHashHex = key
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO pipeline_dedup (hash, attack_id, report_json) VALUES ($1, $2, $3)
		ON CONFLICT (hash) DO UPDATE SET attack_id = EXCLUDED.attack_id, report_json = EXCLUDED.report_json`,
		key, entry.CanonicalSessionID, data)
	return err
}

func (s *PostgresDedupStore) LinkSession(ctx context.Context, hash [sha256.Size]byte, sessionID string) error {
	return linkDedup(ctx, s.db, `
		UPDATE pipeline_dedup SET report_json = jsonb_set(report_json, '{linked_sessions}',
			COALESCE(NULLIF(report_json->'linked_sessions', 'null'::jsonb), '[]'::jsonb) || to_jsonb($2::text))
		WHERE hash = $1 AND NOT COALESCE(report_json->'linked_sessions' ? $2::text, false)`,
		hex.EncodeToString(hash[:]), sessionID)
}

func (s *PostgresDedupStore) LookupPayload(ctx context.Context, sha256Hex string) (*CachedPayloadAnalysis, bool, error) {
	return lookupDedup[CachedPayloadAnalysis](ctx, s.db, "SELECT report_json FROM pipeline_payload_dedup WHERE sha256 = $1", payloadKey(sha256Hex))
}

func (s *PostgresDedupStore) StorePayload(ctx context.Context, entry CachedPayloadAnalysis) error {
	entry.SHA256 = payloadKey(entry.SHA256)
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO pipeline_payload_dedup (sha256, report_json) VALUES ($1, $2)
		ON CONFLICT (sha256) DO UPDATE SET report_json = EXCLUDED.report_json`, entry.SHA256, data)
	return err
}

func (s *PostgresDedupStore) LinkPayloadSession(ctx context.Context, sha256Hex, sessionID string) error {
	return linkDedup(ctx, s.db, `
		UPDATE pipeline_payload_dedup SET report_json = jsonb_set(report_json, '{seen_in_sessions}',
			COALESCE(NULLIF(report_json->'seen_in_sessions', 'null'::jsonb), '[]'::jsonb) || to_jsonb($2::text))
		WHERE sha256 = $1 AND NOT COALESCE(report_json->'seen_in_sessions' ? $2::text, false)`, payloadKey(sha256Hex), sessionID)
}

func payloadKey(sha256Hex string) string {
	return strings.ToLower(strings.TrimSpace(sha256Hex))
}

func lookupDedup[T any](ctx context.Context, db *sql.DB, query, key string) (*T, bool, error) {
	var data []byte
	if err := db.QueryRowContext(ctx, query, key).Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var entry T
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, false, err
	}
	return &entry, true, nil
}

func linkDedup(ctx context.Context, db *sql.DB, query, key, sessionID string) error {
	if sessionID == "" {
		return ctx.Err()
	}
	_, err := db.ExecContext(ctx, query, key, sessionID)
	return err
}

type PostgresJobQueue struct {
	db *sql.DB
}

var _ JobQueue = (*PostgresJobQueue)(nil)

func NewPostgresJobQueue(db *sql.DB) *PostgresJobQueue {
	return &PostgresJobQueue{db: db}
}

func (q *PostgresJobQueue) Enqueue(ctx context.Context, job AnalysisJob) error {
	if job.JobID == "" {
		return errors.New("job ID must not be empty")
	}
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = q.db.ExecContext(ctx, `
		INSERT INTO pipeline_jobs (job_id, payload) VALUES ($1, $2) ON CONFLICT (job_id) DO NOTHING`, job.JobID, data)
	return err
}

func (q *PostgresJobQueue) Dequeue(ctx context.Context) (AnalysisJob, error) {
	for {
		job, found, err := q.TryDequeue(ctx)
		if found || err != nil {
			return job, err
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return AnalysisJob{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func (q *PostgresJobQueue) TryDequeue(ctx context.Context) (AnalysisJob, bool, error) {
	var data []byte
	err := q.db.QueryRowContext(ctx, `
		WITH next_job AS (
			SELECT job_id FROM pipeline_jobs WHERE status = 'pending'
			ORDER BY created_at, job_id LIMIT 1 FOR UPDATE SKIP LOCKED
		)
		UPDATE pipeline_jobs AS j SET status = 'processing', updated_at = now()
		FROM next_job WHERE j.job_id = next_job.job_id RETURNING j.payload`).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return AnalysisJob{}, false, nil
	}
	if err != nil {
		return AnalysisJob{}, false, err
	}
	var job AnalysisJob
	if err := json.Unmarshal(data, &job); err != nil {
		return AnalysisJob{}, false, fmt.Errorf("decode queued job: %w", err)
	}
	return job, true, nil
}

func (q *PostgresJobQueue) PendingDepth(ctx context.Context) (int64, error) {
	var depth int64
	err := q.db.QueryRowContext(ctx, "SELECT count(*) FROM pipeline_jobs WHERE status = 'pending'").Scan(&depth)
	return depth, err
}

func (q *PostgresJobQueue) Finish(ctx context.Context, jobID string, jobErr error) error {
	status := "done"
	if jobErr != nil {
		status = "failed"
	}
	return q.updateProcessingStatus(ctx, jobID, status)
}

func (q *PostgresJobQueue) Requeue(ctx context.Context, jobID string) error {
	return q.updateProcessingStatus(ctx, jobID, "pending")
}

func (q *PostgresJobQueue) updateProcessingStatus(ctx context.Context, jobID, status string) error {
	result, err := q.db.ExecContext(ctx, `
		UPDATE pipeline_jobs SET status = $2, updated_at = now() WHERE job_id = $1 AND status = 'processing'`, jobID, status)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("job %q is not processing", jobID)
	}
	return nil
}

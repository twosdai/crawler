package pipeline

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/twosdai/crawler/internal/storage"
)

const (
	// DefaultJobLease is the visibility timeout before a processing job is reclaimed after a hard worker crash.
	DefaultJobLease = 5 * time.Minute
	// DefaultMaxJobAttempts caps repeated crash-loop retries before marking a job failed.
	DefaultMaxJobAttempts = 5
)

// ErrJobLeaseLost indicates that another worker reclaimed the job or it is no longer processing.
var ErrJobLeaseLost = errors.New("job lease lost")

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

func (s *PostgresDedupStore) LookupSession(ctx context.Context, hash [sha256.Size]byte, version AnalysisVersion) (*CachedSessionAnalysis, bool, error) {
	v := version.normalized()
	return lookupDedup[CachedSessionAnalysis](ctx, s.db,
		"SELECT report_json FROM pipeline_dedup WHERE hash = $1 AND model_version = $2 AND sandbox_version = $3",
		hex.EncodeToString(hash[:]), v.ModelVersion, v.SandboxVersion)
}

func (s *PostgresDedupStore) StoreSession(ctx context.Context, hash [sha256.Size]byte, entry CachedSessionAnalysis) error {
	key := hex.EncodeToString(hash[:])
	if entry.CommandHashHex == "" {
		entry.CommandHashHex = key
	}
	entry.ModelVersion = normalizeVersion(entry.ModelVersion)
	entry.SandboxVersion = normalizeVersion(entry.SandboxVersion)
	data, err := storage.MarshalJSONB(entry)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO pipeline_dedup (hash, model_version, sandbox_version, attack_id, report_json)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (hash, model_version, sandbox_version)
		DO UPDATE SET attack_id = EXCLUDED.attack_id, report_json = EXCLUDED.report_json`,
		key, entry.ModelVersion, entry.SandboxVersion, databaseText(entry.CanonicalSessionID), data)
	return err
}

func (s *PostgresDedupStore) LinkSession(ctx context.Context, hash [sha256.Size]byte, version AnalysisVersion, sessionID string) error {
	if sessionID == "" {
		return ctx.Err()
	}
	v := version.normalized()
	_, err := s.db.ExecContext(ctx, `
		UPDATE pipeline_dedup SET report_json = jsonb_set(report_json, '{linked_sessions}',
			COALESCE(NULLIF(report_json->'linked_sessions', 'null'::jsonb), '[]'::jsonb) || to_jsonb($4::text))
		WHERE hash = $1 AND model_version = $2 AND sandbox_version = $3
		  AND NOT COALESCE(report_json->'linked_sessions' ? $4::text, false)`,
		hex.EncodeToString(hash[:]), v.ModelVersion, v.SandboxVersion, databaseText(sessionID))
	return err
}

func (s *PostgresDedupStore) LookupPayload(ctx context.Context, sha256Hex, sandboxVersion string) (*CachedPayloadAnalysis, bool, error) {
	return lookupDedup[CachedPayloadAnalysis](ctx, s.db,
		"SELECT report_json FROM pipeline_payload_dedup WHERE sha256 = $1 AND sandbox_version = $2",
		payloadKey(sha256Hex), normalizeVersion(sandboxVersion))
}

func (s *PostgresDedupStore) StorePayload(ctx context.Context, entry CachedPayloadAnalysis) error {
	entry.SHA256 = payloadKey(entry.SHA256)
	entry.SandboxVersion = normalizeVersion(entry.SandboxVersion)
	data, err := storage.MarshalJSONB(entry)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO pipeline_payload_dedup (sha256, sandbox_version, report_json)
		VALUES ($1, $2, $3)
		ON CONFLICT (sha256, sandbox_version) DO UPDATE SET report_json = EXCLUDED.report_json`,
		entry.SHA256, entry.SandboxVersion, data)
	return err
}

func (s *PostgresDedupStore) LinkPayloadSession(ctx context.Context, sha256Hex, sandboxVersion, sessionID string) error {
	if sessionID == "" {
		return ctx.Err()
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE pipeline_payload_dedup SET report_json = jsonb_set(report_json, '{seen_in_sessions}',
			COALESCE(NULLIF(report_json->'seen_in_sessions', 'null'::jsonb), '[]'::jsonb) || to_jsonb($3::text))
		WHERE sha256 = $1 AND sandbox_version = $2
		  AND NOT COALESCE(report_json->'seen_in_sessions' ? $3::text, false)`,
		payloadKey(sha256Hex), normalizeVersion(sandboxVersion), databaseText(sessionID))
	return err
}

func payloadKey(sha256Hex string) string {
	return strings.ToLower(strings.TrimSpace(sha256Hex))
}

func lookupDedup[T any](ctx context.Context, db *sql.DB, query string, args ...any) (*T, bool, error) {
	var data []byte
	if err := db.QueryRowContext(ctx, query, args...).Scan(&data); err != nil {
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

// PostgresJobQueueConfig tunes lease expiration and crash-recovery retries for PostgresJobQueue.
type PostgresJobQueueConfig struct {
	LeaseTimeout time.Duration
	MaxAttempts  int
}

type PostgresJobQueue struct {
	db          *sql.DB
	lease       time.Duration
	maxAttempts int
	mu          sync.Mutex
	leases      map[string]string
}

var _ JobQueue = (*PostgresJobQueue)(nil)

func NewPostgresJobQueue(db *sql.DB) *PostgresJobQueue {
	return NewPostgresJobQueueWithConfig(db, PostgresJobQueueConfig{})
}

func NewPostgresJobQueueWithConfig(db *sql.DB, cfg PostgresJobQueueConfig) *PostgresJobQueue {
	lease := cfg.LeaseTimeout
	if lease <= 0 {
		lease = DefaultJobLease
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxJobAttempts
	}
	return &PostgresJobQueue{
		db:          db,
		lease:       lease,
		maxAttempts: maxAttempts,
		leases:      make(map[string]string),
	}
}

func (q *PostgresJobQueue) LeaseDuration() time.Duration {
	return q.lease
}

func (q *PostgresJobQueue) leaseMillis() int64 {
	return max(q.lease.Milliseconds(), 1)
}

func (q *PostgresJobQueue) Enqueue(ctx context.Context, job AnalysisJob) error {
	if job.JobID == "" {
		return errors.New("job ID must not be empty")
	}
	job.JobID = databaseText(job.JobID)
	data, err := storage.MarshalJSONB(job)
	if err != nil {
		return err
	}
	_, err = q.db.ExecContext(ctx, `
		INSERT INTO pipeline_jobs (job_id, payload) VALUES ($1, $2) ON CONFLICT (job_id) DO NOTHING`, job.JobID, data)
	return err
}

// ReclaimStale resets processing jobs whose lease has expired back to pending,
// or marks them failed if they have exhausted MaxAttempts.
func (q *PostgresJobQueue) ReclaimStale(ctx context.Context) (int64, error) {
	leaseMS := q.leaseMillis()
	if q.maxAttempts > 0 {
		if _, err := q.db.ExecContext(ctx, `
			UPDATE pipeline_jobs
			SET status = 'failed', lease_expires_at = NULL, lease_token = NULL, updated_at = now()
			WHERE status = 'processing'
			  AND attempts >= $1
			  AND (lease_expires_at <= now() OR (lease_expires_at IS NULL AND updated_at <= now() - $2 * interval '1 millisecond'))`,
			q.maxAttempts, leaseMS); err != nil {
			return 0, err
		}
	}
	res, err := q.db.ExecContext(ctx, `
		UPDATE pipeline_jobs
		SET status = 'pending', lease_expires_at = NULL, lease_token = NULL, updated_at = now()
		WHERE status = 'processing'
		  AND (lease_expires_at <= now() OR (lease_expires_at IS NULL AND updated_at <= now() - $1 * interval '1 millisecond'))`,
		leaseMS)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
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
	if _, err := q.ReclaimStale(ctx); err != nil {
		return AnalysisJob{}, false, err
	}
	token := newLeaseToken()
	var (
		jobID string
		data  []byte
	)
	err := q.db.QueryRowContext(ctx, `
		WITH next_job AS (
			SELECT job_id FROM pipeline_jobs WHERE status = 'pending'
			ORDER BY created_at, job_id LIMIT 1 FOR UPDATE SKIP LOCKED
		)
		UPDATE pipeline_jobs AS j
		SET status = 'processing',
			lease_expires_at = now() + $1 * interval '1 millisecond',
			lease_token = $2,
			attempts = j.attempts + 1,
			updated_at = now()
		FROM next_job
		WHERE j.job_id = next_job.job_id
		RETURNING j.job_id, j.payload`, q.leaseMillis(), token).Scan(&jobID, &data)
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
	q.mu.Lock()
	q.leases[jobID] = token
	q.mu.Unlock()
	return job, true, nil
}

// ExtendLease refreshes the lease expiration for an actively processing job owned by this queue instance.
func (q *PostgresJobQueue) ExtendLease(ctx context.Context, jobID string) error {
	jobID = databaseText(jobID)
	q.mu.Lock()
	token := q.leases[jobID]
	q.mu.Unlock()

	result, err := q.db.ExecContext(ctx, `
		UPDATE pipeline_jobs
		SET lease_expires_at = now() + $2 * interval '1 millisecond', updated_at = now()
		WHERE job_id = $1 AND status = 'processing' AND ($3 = '' OR lease_token = $3)`,
		jobID, q.leaseMillis(), token)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("job %q is not processing: %w", jobID, ErrJobLeaseLost)
	}
	return nil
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
	return q.updateProcessingStatus(ctx, jobID, status, false)
}

func (q *PostgresJobQueue) Requeue(ctx context.Context, jobID string) error {
	return q.updateProcessingStatus(ctx, jobID, "pending", true)
}

func (q *PostgresJobQueue) updateProcessingStatus(ctx context.Context, jobID, status string, refundAttempt bool) error {
	jobID = databaseText(jobID)
	q.mu.Lock()
	token := q.leases[jobID]
	delete(q.leases, jobID)
	q.mu.Unlock()

	query := `
		UPDATE pipeline_jobs
		SET status = $2, lease_expires_at = NULL, lease_token = NULL, updated_at = now()
		WHERE job_id = $1 AND status = 'processing' AND ($3 = '' OR lease_token = $3)`
	if refundAttempt {
		query = `
			UPDATE pipeline_jobs
			SET status = $2, lease_expires_at = NULL, lease_token = NULL,
				attempts = GREATEST(attempts - 1, 0), updated_at = now()
			WHERE job_id = $1 AND status = 'processing' AND ($3 = '' OR lease_token = $3)`
	}
	result, err := q.db.ExecContext(ctx, query, jobID, status, token)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("job %q is not processing: %w", jobID, ErrJobLeaseLost)
	}
	return nil
}

func newLeaseToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

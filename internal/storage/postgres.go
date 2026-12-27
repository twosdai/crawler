package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type PostgresStore struct {
	db *sql.DB
}

func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

func OpenPostgres(ctx context.Context, dsn string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection configuration")
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, errors.New("unable to connect to PostgreSQL with the supplied configuration")
	}
	if err := ApplyMigrations(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

const attackColumns = `a.id, a.started_at, a.ended_at, a.sensor, a.region, a.protocol, a.destination_port,
	host(a.src_ip) AS src_ip, a.src_country, a.asn, to_json(a.mitre_techniques) AS mitre_techniques, a.campaign`

type scanner interface {
	Scan(...any) error
}

func scanAttack(row scanner) (*Attack, error) {
	var a Attack
	var mitre []byte
	err := row.Scan(&a.ID, &a.StartedAt, &a.EndedAt, &a.Sensor, &a.Region, &a.Protocol, &a.DestinationPort,
		&a.SourceIP, &a.SourceCountry, &a.ASN, &mitre, &a.Campaign)
	if err != nil {
		return nil, notFound(err)
	}
	if err := json.Unmarshal(mitre, &a.MITRETechniques); err != nil {
		return nil, err
	}
	return &a, nil
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

type predicates struct {
	clauses []string
	args    []any
}

func (p *predicates) add(clause string, value any) {
	p.args = append(p.args, value)
	p.clauses = append(p.clauses, fmt.Sprintf(clause, len(p.args)))
}

func (p *predicates) timeRange(from, to time.Time) {
	if !from.IsZero() {
		p.add("a.started_at >= $%d", from)
	}
	if !to.IsZero() {
		p.add("a.started_at < $%d", to)
	}
}

func (p *predicates) where() string {
	if len(p.clauses) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(p.clauses, " AND ")
}

func attackPredicates(f AttackFilter) predicates {
	var p predicates
	p.timeRange(f.From, f.To)
	for _, pair := range []struct{ clause, value string }{
		{"a.sensor = $%d", f.Sensor},
		{"a.region = $%d", f.Region},
		{"a.protocol = $%d", f.Protocol},
		{"a.src_ip = $%d::inet", f.SourceIP},
		{"a.mitre_techniques @> ARRAY[$%d::text]", f.MITRE},
		{`EXISTS (SELECT 1 FROM attack_payloads AS ap WHERE ap.attack_id = a.id AND ap.payload_sha256 = $%d)`, f.PayloadSHA256},
	} {
		if pair.value != "" {
			p.add(pair.clause, pair.value)
		}
	}
	if f.ASN != 0 {
		p.add("a.asn = $%d", f.ASN)
	}
	return p
}

func (s *PostgresStore) ListAttacks(ctx context.Context, f AttackFilter) ([]Attack, int, error) {
	p := attackPredicates(f)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM attacks AS a"+p.where(), p.args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := "SELECT " + attackColumns + " FROM attacks AS a" + p.where() +
		fmt.Sprintf(" ORDER BY a.started_at DESC, a.id COLLATE \"C\" LIMIT $%d OFFSET $%d", len(p.args)+1, len(p.args)+2)
	rows, err := tx.QueryContext(ctx, query, append(p.args, limitAttacks(f.Limit), max(f.Offset, 0))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	attacks := make([]Attack, 0, limitAttacks(f.Limit))
	for rows.Next() {
		a, err := scanAttack(rows)
		if err != nil {
			return nil, 0, err
		}
		attacks = append(attacks, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return attacks, total, nil
}

func (s *PostgresStore) GetAttack(ctx context.Context, id string) (*Attack, error) {
	return scanAttack(s.db.QueryRowContext(ctx, "SELECT "+attackColumns+`
		FROM attack_ids AS ids JOIN attacks AS a USING (id, started_at) WHERE ids.id = $1`, id))
}

func decodeJSONRow[T any](row *sql.Row) (*T, error) {
	var data []byte
	if err := row.Scan(&data); err != nil {
		return nil, notFound(err)
	}
	var result T
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) GetAttackTimeline(ctx context.Context, id string) ([]TimelineEvent, error) {
	events, err := decodeJSONRow[[]TimelineEvent](s.db.QueryRowContext(ctx, `
		SELECT COALESCE((
			SELECT json_agg(e ORDER BY e.occurred_at, e.sequence) FROM (
				SELECT occurred_at, sequence, kind, description, terminal_output
				FROM attack_timeline_events WHERE attack_id = a.id
			) AS e
		), '[]'::json)
		FROM attack_ids AS ids JOIN attacks AS a USING (id, started_at) WHERE ids.id = $1`, id))
	if err != nil {
		return nil, err
	}
	return *events, nil
}

func (s *PostgresStore) GetAttackAnalysis(ctx context.Context, id string) (*AttackAnalysis, error) {
	return decodeJSONRow[AttackAnalysis](s.db.QueryRowContext(ctx, `
		SELECT to_json(analysis) FROM (
			SELECT aa.*, COALESCE((
				SELECT json_agg(p ORDER BY p.sha256) FROM (
					SELECT p.sha256, p.size_bytes, p.file_type FROM attack_payloads AS ap
					JOIN payloads AS p ON p.sha256 = ap.payload_sha256 WHERE ap.attack_id = aa.attack_id
				) AS p
			), '[]'::json) AS payloads
			FROM attack_analyses AS aa WHERE attack_id = $1
		) AS analysis`, id))
}

func (s *PostgresStore) GetPayload(ctx context.Context, sha256 string) (*PayloadDetail, error) {
	return decodeJSONRow[PayloadDetail](s.db.QueryRowContext(ctx, `
		SELECT to_json(payload) FROM (
			SELECT p.*, COALESCE((
				SELECT json_agg(sessions ORDER BY sessions.started_at DESC, sessions.id COLLATE "C") FROM (
					SELECT `+attackColumns+` FROM attack_payloads AS ap JOIN attack_ids AS ids ON ids.id = ap.attack_id
					JOIN attacks AS a ON a.id = ids.id AND a.started_at = ids.started_at
					WHERE ap.payload_sha256 = p.sha256
				) AS sessions
			), '[]'::json) AS attacks
			FROM payloads AS p WHERE p.sha256 = $1
		) AS payload`, sha256))
}

func (s *PostgresStore) GetTrends(ctx context.Context, f TrendsFilter) (*TrendsReport, error) {
	var p predicates
	p.timeRange(f.From, f.To)
	bucketArg := len(p.args) + 1
	bucket := normalizedBucket(f.Bucket)
	args := append(p.args, fmt.Sprintf("%d microseconds", max(bucket.Microseconds(), 1)), topLimit)
	query := fmt.Sprintf(`
		WITH selected AS (
			SELECT a.id, a.started_at, a.protocol, a.destination_port, a.src_country, a.asn, a.campaign
			FROM attacks AS a%s
		), counts AS (
			SELECT d.metric, d.value, count(*) AS count FROM selected AS a
			CROSS JOIN LATERAL (VALUES
				('top_protocols', a.protocol), ('top_ports', a.destination_port::text),
				('top_source_countries', a.src_country), ('top_source_asns', NULLIF(a.asn, 0)::text),
				('emerging_campaigns', a.campaign)
			) AS d(metric, value)
			WHERE d.value <> '' GROUP BY d.metric, d.value
			UNION ALL
			SELECT 'emerging_payloads', ap.payload_sha256, count(*) FROM selected AS a
			JOIN attack_payloads AS ap ON ap.attack_id = a.id GROUP BY ap.payload_sha256
		), ranked AS (
			SELECT *, row_number() OVER (PARTITION BY metric ORDER BY count DESC, value COLLATE "C") AS rank FROM counts
		), trends AS (
			SELECT metric, jsonb_agg(jsonb_build_object('value', value, 'count', count) ORDER BY rank) AS items
			FROM ranked WHERE rank <= $%d GROUP BY metric
		), buckets AS (
			SELECT time_bucket($%d::interval, started_at) AS start, count(*) AS count FROM selected GROUP BY 1
		)
		SELECT COALESCE((SELECT jsonb_object_agg(metric, items) FROM trends), '{}'::jsonb)
			|| jsonb_build_object('buckets', COALESCE(
				(SELECT jsonb_agg(buckets ORDER BY start) FROM buckets), '[]'::jsonb))
	`, p.where(), bucketArg+1, bucketArg)
	var data []byte
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&data); err != nil {
		return nil, err
	}
	report := emptyTrends()
	if err := json.Unmarshal(data, report); err != nil {
		return nil, err
	}
	return report, nil
}

var _ Store = (*PostgresStore)(nil)
var _ Store = (*MemoryStore)(nil)

CREATE TABLE pipeline_dedup (
    hash text PRIMARY KEY,
    attack_id text NOT NULL,
    report_json jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE pipeline_payload_dedup (
    sha256 text PRIMARY KEY,
    report_json jsonb NOT NULL
);

CREATE TABLE pipeline_jobs (
    job_id text PRIMARY KEY,
    payload jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'done', 'failed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX pipeline_jobs_pending_idx ON pipeline_jobs (created_at, job_id) WHERE status = 'pending';

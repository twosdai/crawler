ALTER TABLE pipeline_jobs
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN lease_token text,
    ADD COLUMN attempts integer NOT NULL DEFAULT 0;

CREATE INDEX pipeline_jobs_processing_lease_idx
    ON pipeline_jobs (lease_expires_at, job_id)
    WHERE status = 'processing';

ALTER TABLE pipeline_dedup
    ADD COLUMN model_version text NOT NULL DEFAULT '',
    ADD COLUMN sandbox_version text NOT NULL DEFAULT '';

ALTER TABLE pipeline_dedup
    DROP CONSTRAINT pipeline_dedup_pkey,
    ADD PRIMARY KEY (hash, model_version, sandbox_version);

ALTER TABLE pipeline_payload_dedup
    ADD COLUMN sandbox_version text NOT NULL DEFAULT '';

ALTER TABLE pipeline_payload_dedup
    DROP CONSTRAINT pipeline_payload_dedup_pkey,
    ADD PRIMARY KEY (sha256, sandbox_version);

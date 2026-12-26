CREATE EXTENSION IF NOT EXISTS timescaledb;

CREATE TABLE attack_ids (
    id text PRIMARY KEY,
    started_at timestamptz NOT NULL,
    UNIQUE (id, started_at)
);

CREATE TABLE attacks (
    id text NOT NULL,
    started_at timestamptz NOT NULL,
    ended_at timestamptz CHECK (ended_at >= started_at),
    sensor text NOT NULL,
    region text NOT NULL,
    protocol text NOT NULL,
    destination_port integer NOT NULL CHECK (destination_port BETWEEN 1 AND 65535),
    src_ip inet NOT NULL,
    src_country text NOT NULL DEFAULT '',
    asn bigint NOT NULL DEFAULT 0 CHECK (asn BETWEEN 0 AND 4294967295),
    mitre_techniques text[] NOT NULL DEFAULT '{}',
    campaign text NOT NULL DEFAULT '',
    PRIMARY KEY (id, started_at),
    FOREIGN KEY (id, started_at) REFERENCES attack_ids (id, started_at) ON DELETE CASCADE,
    CHECK (masklen(src_ip) = CASE family(src_ip) WHEN 4 THEN 32 ELSE 128 END)
);

SELECT create_hypertable('attacks', 'started_at');

CREATE INDEX attacks_sensor_time_idx ON attacks (sensor, started_at DESC);
CREATE INDEX attacks_region_time_idx ON attacks (region, started_at DESC);
CREATE INDEX attacks_protocol_time_idx ON attacks (protocol, started_at DESC);
CREATE INDEX attacks_src_ip_time_idx ON attacks (src_ip, started_at DESC);
CREATE INDEX attacks_asn_time_idx ON attacks (asn, started_at DESC);
CREATE INDEX attacks_mitre_idx ON attacks USING gin (mitre_techniques);

CREATE TABLE attack_timeline_events (
    attack_id text NOT NULL REFERENCES attack_ids (id) ON DELETE CASCADE,
    occurred_at timestamptz NOT NULL,
    sequence bigint NOT NULL CHECK (sequence >= 0),
    kind text NOT NULL,
    description text NOT NULL DEFAULT '',
    terminal_output text NOT NULL DEFAULT '',
    PRIMARY KEY (attack_id, occurred_at, sequence)
);

SELECT create_hypertable('attack_timeline_events', 'occurred_at');

CREATE TABLE attack_analyses (
    attack_id text PRIMARY KEY REFERENCES attack_ids (id) ON DELETE CASCADE,
    narrative text NOT NULL,
    mitre_techniques text[] NOT NULL DEFAULT '{}',
    iocs jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(iocs) = 'array'),
    yara_rules text[] NOT NULL DEFAULT '{}',
    sigma_rules text[] NOT NULL DEFAULT '{}'
);

CREATE TABLE payloads (
    sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    file_type text NOT NULL,
    decompiled_summary text NOT NULL DEFAULT '',
    yara_hits text[] NOT NULL DEFAULT '{}',
    raw_object_key text NOT NULL DEFAULT ''
);

CREATE TABLE attack_payloads (
    attack_id text NOT NULL REFERENCES attack_ids (id) ON DELETE CASCADE,
    payload_sha256 text NOT NULL REFERENCES payloads (sha256) ON DELETE CASCADE,
    PRIMARY KEY (attack_id, payload_sha256)
);

CREATE INDEX attack_payloads_sha256_idx ON attack_payloads (payload_sha256, attack_id);

CREATE TABLE api_keys (
    name text PRIMARY KEY,
    key_hash bytea NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
    scopes text[] NOT NULL DEFAULT '{read}',
    rate_limit_rpm integer NOT NULL CHECK (rate_limit_rpm > 0)
);

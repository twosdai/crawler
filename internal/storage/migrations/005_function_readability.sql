ALTER TABLE payload_functions
    ADD COLUMN recovered_name text NOT NULL DEFAULT '',
    ADD COLUMN package_name text NOT NULL DEFAULT '',
    ADD COLUMN source_file text NOT NULL DEFAULT '',
    ADD COLUMN source_line integer NOT NULL DEFAULT 0,
    ADD COLUMN standard_library boolean NOT NULL DEFAULT false;

CREATE TABLE function_annotations (
    payload_sha256 text NOT NULL REFERENCES payloads (sha256) ON DELETE CASCADE,
    prompt_key text NOT NULL,
    annotation jsonb NOT NULL,
    PRIMARY KEY (payload_sha256, prompt_key)
);

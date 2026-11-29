CREATE TABLE project_runs (
    id uuid PRIMARY KEY,
    project_id text NOT NULL CHECK (project_id <> ''),
    snapshot_id text NOT NULL CHECK (snapshot_id ~ '^[a-f0-9]{64}$')
);

CREATE TABLE analyzer_executions (
    id uuid PRIMARY KEY,
    run_id uuid NOT NULL REFERENCES project_runs (id),
    analyzer_key text NOT NULL CHECK (analyzer_key ~ '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$'),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    UNIQUE (run_id, analyzer_key)
);

CREATE TABLE analyzer_attempts (
    id uuid PRIMARY KEY,
    execution_id uuid NOT NULL REFERENCES analyzer_executions (id),
    number integer NOT NULL CHECK (number > 0),
    status text NOT NULL DEFAULT 'running',
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    error_code text CHECK (error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    result jsonb,
    UNIQUE (execution_id, number),
    CHECK (
        (status = 'running' AND finished_at IS NULL AND error_code IS NULL AND result IS NULL)
        OR (status = 'succeeded' AND finished_at IS NOT NULL AND error_code IS NULL)
        OR (status = 'failed' AND finished_at IS NOT NULL AND error_code IS NOT NULL)
    )
);

CREATE TABLE result_artifacts (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL REFERENCES analyzer_attempts (id),
    artifact_type text NOT NULL CHECK (artifact_type <> ''),
    uri text NOT NULL CHECK (uri <> ''),
    sha256 text NOT NULL CHECK (sha256 ~ '^[a-f0-9]{64}$')
);
CREATE INDEX result_artifacts_attempt_idx ON result_artifacts (attempt_id);

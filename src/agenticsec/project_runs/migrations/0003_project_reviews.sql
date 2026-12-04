CREATE TABLE project_reviews (
    review_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id uuid NOT NULL REFERENCES project_runs (id),
    project_id text NOT NULL CHECK (project_id <> ''),
    snapshot_id text NOT NULL CHECK (snapshot_id ~ '^[a-f0-9]{64}$'),
    idempotency_key text NOT NULL CHECK (idempotency_key <> ''),
    workflow_version integer NOT NULL CHECK (workflow_version > 0),
    data_mode text NOT NULL CHECK (data_mode IN ('metadata_only', 'approved_excerpts')),
    status text NOT NULL DEFAULT 'pending_dispatch'
        CHECK (status IN ('pending_dispatch', 'queued', 'running', 'finished', 'failed')),
    dispatch_generation integer NOT NULL DEFAULT 1 CHECK (dispatch_generation > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz CHECK (finished_at >= created_at),
    result jsonb CHECK (jsonb_typeof(result) = 'object'),
    error_code text CHECK (error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    UNIQUE (project_id, idempotency_key),
    CHECK ((status IN ('finished', 'failed')) = (finished_at IS NOT NULL)),
    CHECK ((status = 'finished') = (result IS NOT NULL)),
    CHECK ((status = 'failed') = (error_code IS NOT NULL))
);

CREATE INDEX project_reviews_unfinished_idx ON project_reviews (status)
    WHERE status IN ('pending_dispatch', 'queued', 'running');

CREATE TABLE project_review_outbox (
    review_id uuid NOT NULL REFERENCES project_reviews (review_id),
    dispatch_generation integer NOT NULL CHECK (dispatch_generation > 0),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (review_id, dispatch_generation)
);

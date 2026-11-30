-- Version 1 runs have no admission metadata.
ALTER TABLE project_runs
    ADD COLUMN profile_id text CHECK (profile_id ~ '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$'),
    ADD COLUMN profile_version integer CHECK (profile_version > 0),
    ADD COLUMN ci_run_id text CHECK (ci_run_id <> ''),
    ADD COLUMN idempotency_key text CHECK (idempotency_key <> ''),
    ADD COLUMN request_hash text CHECK (request_hash ~ '^[a-f0-9]{64}$'),
    ADD COLUMN accepted_at timestamptz,
    ADD COLUMN omissions jsonb CHECK (jsonb_typeof(omissions) = 'array'),
    ADD CHECK (num_nonnulls(profile_id, profile_version, ci_run_id, idempotency_key,
                            request_hash, accepted_at, omissions) IN (0, 7));

CREATE UNIQUE INDEX project_runs_idempotency_idx ON project_runs (project_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

ALTER TABLE analyzer_attempts
    ADD COLUMN result_id uuid,
    ADD UNIQUE (execution_id, id);

-- Reserve an identity on insertion without assigning IDs to historical results.
ALTER TABLE analyzer_attempts ALTER COLUMN result_id SET DEFAULT gen_random_uuid();
CREATE UNIQUE INDEX analyzer_attempts_result_id_idx ON analyzer_attempts (result_id)
    WHERE result_id IS NOT NULL;

ALTER TABLE analyzer_executions
    DROP CONSTRAINT analyzer_executions_run_id_analyzer_key_key,
    ADD COLUMN step_key text CHECK (step_key ~ '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$'),
    ADD COLUMN target_id text CHECK (target_id ~ '^[a-f0-9]{64}$'),
    ADD COLUMN worker_pool text
        CHECK (worker_pool IN ('secret', 'code', 'config', 'dependencies', 'image')),
    ADD COLUMN plan_order integer CHECK (plan_order >= 0),
    ADD COLUMN job jsonb,
    ADD COLUMN status text CHECK (status IN ('pending_dispatch', 'queued', 'running', 'finished')),
    ADD COLUMN dispatch_generation integer NOT NULL DEFAULT 0 CHECK (dispatch_generation >= 0),
    ADD COLUMN lease_token uuid,
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN final_attempt_id uuid,
    ADD FOREIGN KEY (id, final_attempt_id) REFERENCES analyzer_attempts (execution_id, id),
    ADD UNIQUE (id, worker_pool),
    ADD CHECK (num_nonnulls(step_key, target_id, worker_pool, plan_order, job, status) IN (0, 6)),
    ADD CHECK (
        jsonb_typeof(job) = 'object'
        AND job ?& ARRAY['project_id', 'snapshot_id', 'profile_id', 'profile_version',
                         'check_kind', 'target', 'timeout_seconds']
        AND job @> jsonb_build_object(
            'schema_version', 1, 'execution_id', id, 'run_id', run_id, 'analyzer_key', analyzer_key,
            'step_key', step_key, 'target_id', target_id, 'worker_pool', worker_pool
        )
    ),
    ADD CHECK ((lease_token IS NOT NULL) = (status IS NOT DISTINCT FROM 'running')),
    ADD CHECK ((lease_expires_at IS NULL) = (lease_token IS NULL)),
    ADD CHECK ((final_attempt_id IS NOT NULL) = (status IS NOT DISTINCT FROM 'finished'));

CREATE UNIQUE INDEX analyzer_executions_legacy_idx ON analyzer_executions (run_id, analyzer_key)
    WHERE step_key IS NULL;
CREATE UNIQUE INDEX analyzer_executions_step_target_idx
    ON analyzer_executions (run_id, step_key, target_id) WHERE step_key IS NOT NULL;
CREATE UNIQUE INDEX analyzer_executions_plan_order_idx ON analyzer_executions (run_id, plan_order)
    WHERE step_key IS NOT NULL;
CREATE INDEX analyzer_executions_unfinished_pool_idx ON analyzer_executions (worker_pool)
    WHERE status IN ('pending_dispatch', 'queued', 'running');

CREATE TABLE project_scan_outbox (
    execution_id uuid NOT NULL,
    dispatch_generation integer NOT NULL CHECK (dispatch_generation >= 0),
    worker_pool text NOT NULL,
    available_at timestamptz NOT NULL,
    dispatch_deadline timestamptz NOT NULL,
    publish_count integer NOT NULL DEFAULT 0 CHECK (publish_count >= 0),
    lease_token uuid,
    lease_expires_at timestamptz,
    closed_at timestamptz,
    PRIMARY KEY (execution_id, dispatch_generation),
    FOREIGN KEY (execution_id, worker_pool) REFERENCES analyzer_executions (id, worker_pool),
    CHECK ((lease_token IS NULL) = (lease_expires_at IS NULL))
);

CREATE UNIQUE INDEX project_scan_outbox_active_idx ON project_scan_outbox (execution_id)
    WHERE closed_at IS NULL;
CREATE INDEX project_scan_outbox_ready_idx ON project_scan_outbox (available_at, execution_id)
    WHERE closed_at IS NULL;

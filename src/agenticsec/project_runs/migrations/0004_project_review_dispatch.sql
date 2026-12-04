ALTER TABLE project_reviews
    ADD COLUMN attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    ADD COLUMN execution_lease_token uuid,
    ADD COLUMN execution_lease_expires_at timestamptz;

-- A running v3 review has already started once. Allow its delivery to take over.
UPDATE project_reviews
SET attempt_count = 1, execution_lease_token = gen_random_uuid(),
    execution_lease_expires_at = statement_timestamp()
WHERE status = 'running';

ALTER TABLE project_reviews
    ADD CHECK ((execution_lease_token IS NULL) = (execution_lease_expires_at IS NULL)),
    ADD CHECK ((status = 'running') = (execution_lease_token IS NOT NULL)),
    ADD CHECK (status <> 'running' OR attempt_count > 0);

ALTER TABLE project_review_outbox
    ADD COLUMN publish_count integer NOT NULL DEFAULT 0 CHECK (publish_count >= 0),
    ADD COLUMN publish_lease_token uuid,
    ADD COLUMN publish_lease_expires_at timestamptz,
    ADD COLUMN dispatch_deadline timestamptz,
    ADD CHECK ((publish_lease_token IS NULL) = (publish_lease_expires_at IS NULL));

UPDATE project_review_outbox
SET dispatch_deadline = greatest(clock_timestamp(), available_at) + interval '60 seconds';

ALTER TABLE project_review_outbox ALTER COLUMN dispatch_deadline SET NOT NULL;
CREATE INDEX project_review_outbox_ready_idx
    ON project_review_outbox (available_at, review_id, dispatch_generation);

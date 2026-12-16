ALTER TABLE project_reviews
    ADD COLUMN review_budget_expires_at timestamptz,
    ADD COLUMN review_budget_max_requests integer CHECK (review_budget_max_requests > 0),
    ADD COLUMN review_budget_max_tokens bigint CHECK (review_budget_max_tokens > 0),
    ADD COLUMN model_requests_used integer NOT NULL DEFAULT 0 CHECK (model_requests_used >= 0),
    ADD COLUMN model_tokens_charged bigint NOT NULL DEFAULT 0 CHECK (model_tokens_charged >= 0),
    ADD COLUMN last_reconciled_request integer NOT NULL DEFAULT 0
        CHECK (last_reconciled_request >= 0 AND last_reconciled_request <= model_requests_used),
    ADD CHECK (model_requests_used <= review_budget_max_requests),
    ADD CHECK (
        (review_budget_expires_at IS NULL) = (review_budget_max_requests IS NULL)
        AND (review_budget_expires_at IS NULL) = (review_budget_max_tokens IS NULL)
    ),
    ADD CHECK (review_budget_expires_at IS NULL OR workflow_version = 2),
    ADD CHECK (
        review_budget_expires_at IS NOT NULL OR (model_requests_used = 0 AND model_tokens_charged = 0)
    );

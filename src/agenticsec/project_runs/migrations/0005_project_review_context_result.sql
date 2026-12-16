ALTER TABLE project_reviews ALTER COLUMN data_mode DROP NOT NULL;

-- Earlier schemas allowed a data mode for any workflow version.
UPDATE project_reviews SET data_mode = NULL WHERE workflow_version = 2;

ALTER TABLE project_reviews
    ADD CONSTRAINT project_reviews_workflow_data_mode_check
        CHECK ((workflow_version = 2) = (data_mode IS NULL));

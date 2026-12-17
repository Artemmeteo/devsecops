ALTER TABLE project_reviews
    DROP CONSTRAINT project_reviews_workflow_data_mode_check,
    DROP COLUMN data_mode;

CREATE TABLE plume.ai_activity_applications (
    workspace_id bigint NOT NULL,
    activity_id bigint NOT NULL,
    asset_id bigint NOT NULL,
    activity_revision bigint NOT NULL CHECK (activity_revision > 0),
    application_id text NOT NULL,
    catalog_digest text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workspace_id, activity_id),
    FOREIGN KEY (workspace_id, asset_id, activity_id)
        REFERENCES plume.activities(workspace_id, asset_id, id) ON DELETE CASCADE,
    CHECK ((application_id = '' AND catalog_digest = '') OR
           (application_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$' AND catalog_digest ~ '^[0-9a-f]{64}$'))
);

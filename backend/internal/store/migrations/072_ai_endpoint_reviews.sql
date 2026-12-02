ALTER TABLE plume.ai_endpoint_inventory
    ADD COLUMN skill_changes jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(skill_changes) = 'object');

CREATE TABLE plume.ai_endpoint_reviews (
    workspace_id bigint NOT NULL,
    source_id bigint NOT NULL,
    device_ref text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('tool','skill')),
    item_key text NOT NULL CHECK (length(item_key) BETWEEN 1 AND 100),
    marker_digest text NOT NULL CHECK (marker_digest = '' OR marker_digest ~ '^[0-9a-f]{64}$'),
    revision bigint NOT NULL CHECK (revision > 0),
    status text NOT NULL CHECK (status IN ('approved','risk','exception')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 3 AND 300),
    exception_until timestamptz,
    reviewed_by bigint REFERENCES plume.users (id) ON DELETE SET NULL,
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (source_id,device_ref,kind,item_key),
    CHECK ((status = 'exception') = (exception_until IS NOT NULL)),
    FOREIGN KEY (workspace_id,source_id) REFERENCES plume.operations_sources (workspace_id,id) ON DELETE CASCADE,
    FOREIGN KEY (source_id,device_ref) REFERENCES plume.ai_endpoint_inventory (source_id,device_ref) ON DELETE CASCADE
);

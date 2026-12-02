CREATE TABLE plume.ai_endpoint_inventory (
    workspace_id bigint NOT NULL,
    source_id bigint NOT NULL,
    device_ref text NOT NULL CHECK (device_ref ~ '^[0-9a-f]{64}$'),
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    report_digest text NOT NULL CHECK (report_digest ~ '^[0-9a-f]{64}$'),
    report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
    PRIMARY KEY (source_id,device_ref),
    FOREIGN KEY (workspace_id,source_id) REFERENCES plume.operations_sources (workspace_id,id) ON DELETE CASCADE
);

CREATE INDEX ai_endpoint_inventory_latest_idx
    ON plume.ai_endpoint_inventory (workspace_id,observed_at DESC,source_id DESC,device_ref);

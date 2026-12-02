CREATE TABLE plume.shirudo_nodes (
    workspace_id bigint NOT NULL,
    source_id bigint PRIMARY KEY,
    node_ref text NOT NULL CHECK (node_ref ~ '^[0-9a-f]{64}$'),
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    report_digest text NOT NULL CHECK (report_digest ~ '^[0-9a-f]{64}$'),
    report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
    FOREIGN KEY (workspace_id,source_id) REFERENCES plume.operations_sources (workspace_id,id) ON DELETE CASCADE
);

CREATE INDEX shirudo_nodes_workspace_idx ON plume.shirudo_nodes (workspace_id,observed_at DESC,source_id DESC);

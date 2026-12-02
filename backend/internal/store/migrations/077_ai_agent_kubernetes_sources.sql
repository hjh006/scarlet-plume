CREATE TABLE plume.ai_agent_kubernetes_sources (
    workspace_id bigint NOT NULL REFERENCES plume.workspaces(id) ON DELETE CASCADE,
    source_id text NOT NULL,
    namespace text NOT NULL,
    created_by bigint NOT NULL REFERENCES plume.users(id),
    token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    deployment_count integer CHECK (deployment_count BETWEEN 0 AND 1000),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY(workspace_id, source_id)
);

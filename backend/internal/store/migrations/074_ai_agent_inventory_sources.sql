CREATE TABLE plume.ai_agent_inventory_sources (
    workspace_id bigint NOT NULL REFERENCES plume.workspaces(id) ON DELETE CASCADE,
    source_id text NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    imported_by bigint NOT NULL REFERENCES plume.users(id),
    assets jsonb NOT NULL CHECK (jsonb_typeof(assets) = 'array'),
    PRIMARY KEY(workspace_id, source_id)
);

CREATE INDEX ai_agent_inventory_tasks_recent
    ON plume.ai_gateway_tasks(workspace_id, application_id, created_at DESC, id DESC);
CREATE INDEX ai_agent_inventory_tasks_creator
    ON plume.ai_gateway_audit(workspace_id, target) WHERE action = 'gateway.task_created';
CREATE INDEX ai_agent_inventory_tasks_completed
    ON plume.ai_gateway_audit(workspace_id, target, sequence DESC) WHERE action = 'gateway.task_step_completed';
CREATE INDEX ai_agent_inventory_runtime_task
    ON plume.ai_security_runtime_events(source_id, (record#>>'{decision,taskId}'), id DESC)
    WHERE record->>'stage' = 'completed';

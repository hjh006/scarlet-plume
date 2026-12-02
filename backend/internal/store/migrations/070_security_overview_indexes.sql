CREATE INDEX IF NOT EXISTS ai_security_runtime_decisions_received_idx
    ON plume.ai_security_runtime_events (source_id, received_at)
    WHERE record->>'stage' = 'decision';

CREATE INDEX IF NOT EXISTS operations_security_events_received_idx
    ON plume.operations_security_events (workspace_id, created_at);

ALTER TABLE plume.ai_gateway_reservations ADD COLUMN provider_usage jsonb;

CREATE INDEX ai_gateway_finops_recent ON plume.ai_gateway_reservations(workspace_id, created_at DESC, id DESC)
    WHERE authorized->>'kind'='model';

CREATE TABLE plume.ai_gateway_invoice_lines (
    workspace_id bigint NOT NULL,
    request_id text NOT NULL,
    provider text NOT NULL,
    statement_ref text NOT NULL CHECK (length(statement_ref) BETWEEN 1 AND 120),
    line_ref text NOT NULL CHECK (length(line_ref) BETWEEN 1 AND 120),
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    amount_micros bigint NOT NULL CHECK (amount_micros BETWEEN -1000000000000000 AND 1000000000000000),
    document_sha256 text NOT NULL CHECK (document_sha256 = '' OR document_sha256 ~ '^[a-f0-9]{64}$'),
    match_basis text NOT NULL CHECK (match_basis IN ('owner_mapping', 'provider_response_id')),
    recorded_by bigint NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workspace_id, request_id),
    UNIQUE (workspace_id, provider, statement_ref, line_ref),
    FOREIGN KEY (workspace_id, request_id) REFERENCES plume.ai_gateway_reservations(workspace_id, request_id) ON DELETE CASCADE
);

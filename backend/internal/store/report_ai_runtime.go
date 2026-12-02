package store

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type ReportAIRuntimeReceipt struct {
	ID                         int64      `json:"id"`
	SourceID                   int64      `json:"sourceId"`
	EvidenceID                 int64      `json:"evidenceId"`
	EvidenceKind               string     `json:"evidenceKind"`
	ApplicationID              string     `json:"applicationId"`
	CatalogDigest              string     `json:"catalogDigest"`
	Stage                      string     `json:"stage"`
	Kind                       string     `json:"kind"`
	Outcome                    string     `json:"outcome"`
	ExecutionStatus            string     `json:"executionStatus"`
	StoppedGatewayTaskID       string     `json:"stoppedGatewayTaskId,omitempty"`
	GatewayTaskStoppedAt       *time.Time `json:"gatewayTaskStoppedAt,omitempty"`
	GatewayCredentialID        int64      `json:"gatewayCredentialId,omitempty"`
	GatewayCredentialRevokedAt *time.Time `json:"gatewayCredentialRevokedAt,omitempty"`
}

func readReportAIRuntimeEvidence(ctx context.Context, tx pgx.Tx, workspaceID int64, report *ComplianceReport) error {
	if report.Scope.Activity == nil || report.Scope.Activity.Kind != "ai" {
		return nil
	}
	type receiptReference struct {
		position int
		evidence Evidence
	}
	references := make(map[int64][]receiptReference)
	var ids []int64
	for position, entry := range report.Checks {
		for _, evidence := range entry.Evidence {
			if evidence.SourceSystem != aiRuntimeEvidenceSource {
				continue
			}
			value, ok := strings.CutPrefix(evidence.SourceRecord, "runtime-receipt:")
			id, err := strconv.ParseInt(value, 10, 64)
			if !ok || err != nil || id < 1 {
				continue
			}
			if len(references[id]) == 0 {
				ids = append(ids, id)
			}
			references[id] = append(references[id], receiptReference{position, evidence})
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `
		SELECT e.id, s.id, s.application_id, s.catalog_digest, e.record->>'stage',
		       e.record->'decision'->>'kind', e.record->'decision'->>'outcome', e.record->'execution'->>'outcome',
		       COALESCE(t.id,''),t.updated_at,COALESCE(c.id,0),c.revoked_at
		FROM plume.ai_security_runtime_events e JOIN plume.ai_security_runtime_sources s ON s.id=e.source_id
		LEFT JOIN plume.ai_gateway_runtime_events g ON g.workspace_id=s.workspace_id AND g.event_id=e.event_id
		LEFT JOIN plume.ai_gateway_reservations r ON r.workspace_id=g.workspace_id AND r.id=g.reservation_id
		  AND r.application_id=s.application_id AND r.last_audit=e.record
		LEFT JOIN plume.ai_gateway_tasks t ON t.workspace_id=r.workspace_id AND t.id=r.authorized->>'taskId'
		  AND t.application_id=s.application_id AND t.principal_id=e.record->'decision'->>'principalId'
		  AND t.scope_digest=e.record->'decision'->>'taskScopeDigest' AND t.status='cancelled'
		LEFT JOIN plume.ai_gateway_credentials c ON c.workspace_id=r.workspace_id AND c.id=r.credential_id
		  AND c.application_id=s.application_id AND c.revoked_at IS NOT NULL
		WHERE s.workspace_id=$1 AND e.id=ANY($2)
		  AND e.record->'decision'->>'applicationId'=s.application_id
		  AND e.record->'decision'->>'catalogDigest'=s.catalog_digest
		ORDER BY e.id DESC
	`, workspaceID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var receipt ReportAIRuntimeReceipt
		if err := rows.Scan(&receipt.ID, &receipt.SourceID, &receipt.ApplicationID, &receipt.CatalogDigest,
			&receipt.Stage, &receipt.Kind, &receipt.Outcome, &receipt.ExecutionStatus, &receipt.StoppedGatewayTaskID,
			&receipt.GatewayTaskStoppedAt, &receipt.GatewayCredentialID, &receipt.GatewayCredentialRevokedAt); err != nil {
			return err
		}
		for _, ref := range references[receipt.ID] {
			receipt.EvidenceID, receipt.EvidenceKind = ref.evidence.ID, ref.evidence.Kind
			check := &report.Checks[ref.position]
			check.AIRuntimeReceipts = append(check.AIRuntimeReceipts, receipt)
		}
	}
	return rows.Err()
}

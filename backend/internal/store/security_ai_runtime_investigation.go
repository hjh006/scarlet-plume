package store

import (
	"cmp"
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

const runtimeInvestigationEventLimit = 20

type AISecurityRuntimeInvestigation struct {
	ReceiptID      int64                    `json:"receiptId"`
	Request        AISecurityRuntimeRequest `json:"request"`
	Events         []AISecurityRuntimeEvent `json:"events"`
	Truncated      bool                     `json:"truncated"`
	Legacy         bool                     `json:"legacy"`
	ResponseTarget *GatewayResponseTarget   `json:"responseTarget,omitempty"`
}

// AISecurityRuntimeInvestigation anchors an exact, bounded request lookup on a
// receipt already received from a source in the member's workspace.
func (s *Store) AISecurityRuntimeInvestigation(ctx context.Context, ws, actor, receiptID int64, applicationID, catalogDigest string) (AISecurityRuntimeInvestigation, error) {
	var out AISecurityRuntimeInvestigation
	if receiptID <= 0 || (applicationID != "" && !gatewayRuntimeID.MatchString(applicationID)) ||
		(catalogDigest != "" && (applicationID == "" || !securityHex(catalogDigest, 64))) {
		return out, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := securityPlatformMember(ctx, tx, ws, actor, false); err != nil {
			return err
		}
		anchor, err := scanAISecurityRuntimeEvent(tx.QueryRow(ctx, `
			SELECT e.id,s.id,e.event_id,e.record,e.received_at,
				COALESCE(s.revoked_at IS NULL AND c.published_digest=s.catalog_digest AND EXISTS(
					SELECT 1 FROM plume.memberships m WHERE m.workspace_id=s.workspace_id AND m.user_id=s.created_by AND m.role='owner'),false)
			FROM plume.ai_security_runtime_events e JOIN plume.ai_security_runtime_sources s ON s.id=e.source_id
			LEFT JOIN plume.ai_security_configurations c ON c.workspace_id=s.workspace_id
			WHERE e.id=$2 AND s.workspace_id=$1 AND ($3='' OR s.application_id=$3) AND ($4='' OR s.catalog_digest=$4)
				AND e.record->'decision'->>'applicationId'=s.application_id AND e.record->'decision'->>'catalogDigest'=s.catalog_digest
		`, ws, receiptID, applicationID, catalogDigest))
		if err != nil {
			return err
		}
		out.ReceiptID = anchor.ID
		out.Legacy = anchor.Record.AttemptID == ""
		out.Events = []AISecurityRuntimeEvent{anchor}
		out.ResponseTarget, err = gatewayReceiptResponseTarget(ctx, tx, ws, anchor)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT id,source_id,event_id,record,received_at,$8::boolean
			FROM plume.ai_security_runtime_events
			WHERE source_id=$1 AND id<>$2 AND record->>'requestId'=$3
				AND record->'decision'->>'requestDigest'=$4 AND record->'decision'->>'applicationId'=$5
				AND record->'decision'->>'catalogDigest'=$6 AND COALESCE(record->>'attemptId','')=$7
			ORDER BY id DESC LIMIT $9
		`, anchor.SourceID, anchor.ID, anchor.Record.RequestID, anchor.RequestDigest, anchor.ApplicationID, anchor.CatalogDigest, anchor.Record.AttemptID, anchor.Current, runtimeInvestigationEventLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(out.Events) == runtimeInvestigationEventLimit {
				out.Truncated = true
				break
			}
			event, err := scanAISecurityRuntimeEvent(rows)
			if err != nil {
				return err
			}
			out.Events = append(out.Events, event)
		}
		return rows.Err()
	})
	if err != nil {
		return AISecurityRuntimeInvestigation{}, storeError(err)
	}
	slices.SortFunc(out.Events, func(a, b AISecurityRuntimeEvent) int {
		if order := a.OccurredAt.Compare(b.OccurredAt); order != 0 {
			return order
		}
		return cmp.Compare(a.ID, b.ID)
	})
	out.Request = aiRuntimeRequests(out.Events)[0]
	return out, nil
}

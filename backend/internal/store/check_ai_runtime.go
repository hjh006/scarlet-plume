package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const aiRuntimeEvidenceSource = "scarlet-ai-runtime-linked"

func (s *Store) CheckAIRuntimeReceipt(ctx context.Context, workspaceID, actorID, checkID, receiptID int64) (AISecurityRuntimeEvent, error) {
	var event AISecurityRuntimeEvent
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := checkRole(ctx, tx, workspaceID, actorID, false); err != nil {
			return err
		}
		check, err := scanCheck(tx.QueryRow(ctx, checkSelect+" WHERE c.workspace_id=$1 AND c.id=$2", workspaceID, checkID))
		if err != nil {
			return err
		}
		event, err = readCheckAIRuntimeReceipt(ctx, tx, workspaceID, check, receiptID, false)
		return err
	})
	return event, storeError(err)
}

func readCheckAIRuntimeReceipt(ctx context.Context, tx pgx.Tx, workspaceID int64, check Check, receiptID int64, lock bool) (AISecurityRuntimeEvent, error) {
	if check.Requirement.Code != "X01" || check.Activity == nil || check.Activity.Kind != "ai" || receiptID < 1 {
		return AISecurityRuntimeEvent{}, ErrInvalid
	}
	activityQuery := activitySelect + ` WHERE p.workspace_id=$1 AND p.asset_id=$2 AND p.id=$3`
	if lock {
		// Keep the publication, activity revision and binding stable until adoption.
		if _, err := tx.Exec(ctx, `SELECT id FROM plume.workspaces WHERE id=$1 FOR KEY SHARE`, workspaceID); err != nil {
			return AISecurityRuntimeEvent{}, err
		}
		activityQuery += ` FOR SHARE OF p`
	}
	activity, err := scanActivity(tx.QueryRow(ctx, activityQuery, workspaceID, check.AssetID, check.Activity.ID))
	if err != nil {
		return AISecurityRuntimeEvent{}, err
	}
	if activity.Kind != "ai" {
		return AISecurityRuntimeEvent{}, ErrInvalid
	}
	state, err := readAIActivityApplication(ctx, tx, workspaceID, activity)
	if err != nil {
		return AISecurityRuntimeEvent{}, err
	}
	if state.Binding == nil || !state.Binding.Current {
		return AISecurityRuntimeEvent{}, ErrConflict
	}
	query := `
		SELECT e.id,s.id,e.event_id,e.record,e.received_at,s.revoked_at IS NULL AND EXISTS(
			SELECT 1 FROM plume.memberships m WHERE m.workspace_id=s.workspace_id AND m.user_id=s.created_by AND m.role='owner')
		FROM plume.ai_security_runtime_events e JOIN plume.ai_security_runtime_sources s ON s.id=e.source_id
		WHERE e.id=$1 AND s.workspace_id=$2 AND s.application_id=$3 AND s.catalog_digest=$4
			AND e.record->'decision'->>'applicationId'=s.application_id
			AND e.record->'decision'->>'catalogDigest'=s.catalog_digest`
	if lock {
		query += ` FOR SHARE OF s`
	}
	return scanAISecurityRuntimeEvent(tx.QueryRow(ctx, query, receiptID, workspaceID, state.Binding.ApplicationID, state.Binding.CatalogDigest))
}

// AddCheckAIRuntimeEvidence adopts a stored source report for a check without
// treating its execution claims as an independent review.
func (s *Store) AddCheckAIRuntimeEvidence(ctx context.Context, workspaceID, actorID, checkID, receiptID int64, kind string) error {
	if kind == "" {
		kind = "observation"
	}
	if checkID < 1 || receiptID < 1 || (kind != "observation" && kind != "retest") {
		return ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		check, err := checkEdit(ctx, tx, workspaceID, actorID, checkID)
		if err != nil {
			return err
		}
		event, err := readCheckAIRuntimeReceipt(ctx, tx, workspaceID, check, receiptID, true)
		if err != nil {
			return err
		}
		if kind == "retest" {
			if err := checkAIRuntimeRetestAllowed(ctx, tx, check, event); err != nil {
				return err
			}
		}

		ref := "runtime-receipt:" + strconv.FormatInt(receiptID, 10)
		var savedKind string
		err = tx.QueryRow(ctx, `SELECT kind FROM plume.check_evidence
			WHERE check_id=$1 AND source_system=$2 AND source_record=$3 ORDER BY id LIMIT 1`, check.ID, aiRuntimeEvidenceSource, ref).Scan(&savedKind)
		if err == nil {
			if savedKind != kind {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		input := EvidenceInput{
			Kind: kind, SourceSystem: aiRuntimeEvidenceSource, SourceRecord: ref, ObservedAt: event.OccurredAt,
			Summary: fmt.Sprintf("来源报告的回执阶段 %s，调用类型 %s，策略结果 %s，执行结果 %s。目录摘要 %s，请求摘要 %s。",
				event.Stage, event.Kind, event.Outcome, event.ExecutionStatus, event.CatalogDigest, event.RequestDigest),
		}
		if err := validateEvidence(&input); err != nil {
			return err
		}
		_, err = addEvidenceTx(ctx, tx, check, actorID, input, false)
		return err
	})
	return storeError(err)
}

func checkAIRuntimeRetestAllowed(ctx context.Context, tx pgx.Tx, check Check, event AISecurityRuntimeEvent) error {
	terminal := event.Stage == "decision" && event.Outcome == "deny" ||
		event.Stage == "completed" && slices.Contains([]string{"succeeded", "failed", "blocked_output"}, event.ExecutionStatus)
	if check.Status != "needs_work" || check.FeishuTargetDigest != "" || !event.Current || !terminal {
		return ErrEvidenceRequired
	}
	finding, err := runtimeFindingForCheck(ctx, tx, check)
	if err != nil {
		return err
	}
	if finding != nil {
		return ErrEvidenceRequired
	}
	change, err := latestCheckEvent(ctx, tx, check.ID, "changes")
	if err != nil {
		return err
	}
	remediatedAt, err := checkRemediationAt(ctx, tx, check.ID, change)
	if err != nil {
		return err
	}
	if remediatedAt.IsZero() || !event.OccurredAt.After(remediatedAt) || !event.ReceivedAt.After(remediatedAt) {
		return ErrEvidenceRequired
	}
	return nil
}

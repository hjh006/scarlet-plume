package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
	"github.com/jackc/pgx/v5"
)

// GatewayResponseTarget contains only the controls bound by the gateway's own
// admission ledger. Independently uploaded events cannot select a target.
type GatewayResponseTarget struct {
	AuditSequence    int64                      `json:"auditSequence,omitempty"`
	ReservationID    string                     `json:"reservationId,omitempty"`
	ApplicationID    string                     `json:"applicationId"`
	PrincipalID      string                     `json:"principalId"`
	RequestID        string                     `json:"requestId"`
	Kind             string                     `json:"kind"`
	Destination      string                     `json:"destination,omitempty"`
	Decision         string                     `json:"decision,omitempty"`
	ExecutionStatus  string                     `json:"executionStatus"`
	ReservationState string                     `json:"reservationState,omitempty"`
	ObservedAt       time.Time                  `json:"observedAt"`
	Task             *GatewayResponseTask       `json:"task,omitempty"`
	Credential       *GatewayResponseCredential `json:"credential,omitempty"`
}

type GatewayResponseTask struct {
	ID         string    `json:"id"`
	Purpose    string    `json:"purpose"`
	RootTaskID string    `json:"rootTaskId"`
	Status     string    `json:"status"`
	Revision   int64     `json:"revision"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

type GatewayResponseCredential struct {
	ID                int64      `json:"id"`
	Name              string     `json:"name"`
	WorkloadBindingID *int64     `json:"workloadBindingId,omitempty"`
	RevokedAt         *time.Time `json:"revokedAt,omitempty"`
	ExpiresAt         *time.Time `json:"expiresAt,omitempty"`
	Enabled           bool       `json:"enabled"`
}

func gatewayResponseTask(ctx context.Context, tx pgx.Tx, ws int64, record aisecurity.AuditRecord, stepID, stepDigest string) (*GatewayResponseTask, string, error) {
	d := record.Decision
	if !gatewayRuntimeID.MatchString(d.TaskID) || !gatewayRuntimeID.MatchString(stepID) || !gatewayHash.MatchString(stepDigest) {
		return nil, "", nil
	}
	var task GatewayResponseTask
	var tool, model string
	err := tx.QueryRow(ctx, `
		SELECT t.id,t.configuration->>'purpose',t.root_task_id,t.status,t.revision,t.updated_at,s.tool_id,s.model_id
		FROM plume.ai_gateway_tasks t JOIN plume.ai_gateway_task_steps s
		  ON s.workspace_id=t.workspace_id AND s.task_id=t.id
		WHERE t.workspace_id=$1 AND t.id=$2 AND s.step_id=$3 AND s.step_digest=$4
		  AND t.application_id=$5 AND t.principal_id=$6 AND ($7='' OR t.scope_digest=$7)
		  AND t.configuration->>'catalogDigest'=$8 AND ($9='' OR t.configuration->>'purpose'=$9) AND s.kind=$10
	`, ws, d.TaskID, stepID, stepDigest, d.ApplicationID, d.PrincipalID, d.TaskScopeDigest, d.CatalogDigest, d.TaskPurpose, d.Kind).
		Scan(&task.ID, &task.Purpose, &task.RootTaskID, &task.Status, &task.Revision, &task.UpdatedAt, &tool, &model)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", nil
	}
	if model != "" {
		return &task, model, err
	}
	return &task, tool, err
}

func gatewayResponseFromReservation(ctx context.Context, tx pgx.Tx, ws int64, reservationID string, record *aisecurity.AuditRecord, observedAt time.Time) (GatewayResponseTarget, error) {
	var out GatewayResponseTarget
	var admission GatewayAuthorization
	var application, requestID, state string
	var credentialID int64
	var raw []byte
	if err := tx.QueryRow(ctx, `
		SELECT application_id,credential_id,request_id,state,authorized
		FROM plume.ai_gateway_reservations WHERE workspace_id=$1 AND id=$2
	`, ws, reservationID).Scan(&application, &credentialID, &requestID, &state, &raw); err != nil {
		return out, storeError(err)
	}
	if json.Unmarshal(raw, &admission) != nil || application != admission.ApplicationID ||
		credentialID != admission.CredentialID || requestID != admission.RequestID ||
		!gatewayHash.MatchString(admission.RequestDigest) || reservationID != admission.ReservationID {
		return out, ErrConflict
	}
	out = GatewayResponseTarget{ReservationID: reservationID, ApplicationID: application, PrincipalID: admission.PrincipalID,
		RequestID: requestID, Kind: admission.Kind, Destination: admission.ModelID, ReservationState: state, ObservedAt: observedAt,
		ExecutionStatus: "awaiting_result"}
	if record == nil {
		record = &aisecurity.AuditRecord{Decision: aisecurity.Decision{ApplicationID: admission.ApplicationID,
			PrincipalID: admission.PrincipalID, CatalogDigest: admission.CatalogDigest, TaskID: admission.TaskID, Kind: admission.Kind}}
	} else {
		d := record.Decision
		if record.RequestID != requestID || d.RequestDigest != admission.RequestDigest || d.ApplicationID != application ||
			d.PrincipalID != admission.PrincipalID || d.TaskID != admission.TaskID || d.CatalogDigest != admission.CatalogDigest || d.Kind != admission.Kind {
			return GatewayResponseTarget{}, ErrConflict
		}
		if err := tx.QueryRow(ctx, `
			SELECT 1 FROM plume.ai_gateway_runtime_events WHERE workspace_id=$1 AND event_id=$2 AND reservation_id=$3
		`, ws, record.EventID, reservationID).Scan(new(int)); err != nil {
			return GatewayResponseTarget{}, storeError(err)
		}
		out.Decision, out.ExecutionStatus = d.Outcome, record.Execution.Outcome
	}
	task, destination, err := gatewayResponseTask(ctx, tx, ws, *record, admission.TaskStepID, admission.TaskStepDigest)
	if err != nil {
		return GatewayResponseTarget{}, err
	}
	out.Task = task
	if destination != "" {
		out.Destination = destination
	}
	var credential GatewayResponseCredential
	err = tx.QueryRow(ctx, `
		SELECT id,name,workload_binding_id,revoked_at,expires_at,enabled
		FROM plume.ai_gateway_credentials WHERE workspace_id=$1 AND id=$2 AND application_id=$3
	`, ws, credentialID, application).Scan(&credential.ID, &credential.Name, &credential.WorkloadBindingID,
		&credential.RevokedAt, &credential.ExpiresAt, &credential.Enabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return GatewayResponseTarget{}, err
	}
	if err == nil {
		out.Credential = &credential
	}
	return out, nil
}

func (s *Store) GatewayAuditResponseTarget(ctx context.Context, ws, actor, sequence int64) (out GatewayResponseTarget, err error) {
	if sequence < 1 {
		return out, ErrInvalid
	}
	page, err := s.gatewayAudit(ctx, ws, actor, sequence-1, 1, false)
	if err != nil {
		return out, err
	}
	if !page.Valid {
		return out, ErrConflict
	}
	if len(page.Items) != 1 || page.Items[0].Sequence != sequence {
		return out, ErrNotFound
	}
	event := page.Items[0]
	var wrapper struct {
		Audit      aisecurity.AuditRecord `json:"audit"`
		StepID     string                 `json:"stepId"`
		StepDigest string                 `json:"stepDigest"`
	}
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := checkRole(ctx, tx, ws, actor, false); err != nil {
			return err
		}
		var terminal *aisecurity.AuditRecord
		switch event.Action {
		case "gateway.call_reserved":
		case "gateway.call_unknown":
			if err := json.Unmarshal(event.Payload, &wrapper.Audit); err != nil {
				return ErrConflict
			}
			terminal = &wrapper.Audit
		case "gateway.call_settled":
			if err := json.Unmarshal(event.Payload, &wrapper); err != nil {
				return ErrConflict
			}
			terminal = &wrapper.Audit
		case "gateway.task_step_completed":
			if err := json.Unmarshal(event.Payload, &wrapper); err != nil || wrapper.Audit.Decision.TaskID != event.Target {
				return ErrConflict
			}
			record := wrapper.Audit
			task, destination, err := gatewayResponseTask(ctx, tx, ws, record, wrapper.StepID, wrapper.StepDigest)
			if err != nil {
				return err
			}
			if task == nil {
				return ErrNotFound
			}
			out = GatewayResponseTarget{AuditSequence: sequence, ApplicationID: record.Decision.ApplicationID,
				PrincipalID: record.Decision.PrincipalID, RequestID: record.RequestID, Kind: record.Decision.Kind,
				Destination: destination, Decision: record.Decision.Outcome, ExecutionStatus: record.Execution.Outcome,
				ObservedAt: event.OccurredAt, Task: task}
			return nil
		default:
			return ErrNotFound
		}
		var err error
		out, err = gatewayResponseFromReservation(ctx, tx, ws, event.Target, terminal, event.OccurredAt)
		out.AuditSequence = sequence
		return err
	})
	return out, storeError(err)
}

func gatewayReceiptResponseTarget(ctx context.Context, tx pgx.Tx, ws int64, receipt AISecurityRuntimeEvent) (*GatewayResponseTarget, error) {
	var reservationID, eventHash, slug string
	// The same event ID is insufficient: uploaded source facts must exactly
	// match a terminal gateway record independently accepted for the reservation.
	err := tx.QueryRow(ctx, `
		SELECT g.reservation_id,g.event_hash,w.slug FROM plume.ai_gateway_runtime_events g
		JOIN plume.workspaces w ON w.id=g.workspace_id
		WHERE g.workspace_id=$1 AND g.event_id=$2
	`, ws, receipt.EventID).Scan(&reservationID, &eventHash, &slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	settlement := GatewaySettlement{WorkspaceSlug: slug, ReservationID: reservationID, RequestDigest: receipt.RequestDigest, Audit: &receipt.Record}
	if gatewayDigest(settlement) != eventHash {
		return nil, nil
	}
	out, err := gatewayResponseFromReservation(ctx, tx, ws, reservationID, &receipt.Record, receipt.OccurredAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

package store

import (
	"context"
	"errors"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aiagentinventory"
	"github.com/jackc/pgx/v5"
)

const agentKubernetesPrefix = "k8s:"

type AIAgentKubernetesSourceInput struct {
	SourceID  string `json:"sourceId"`
	Namespace string `json:"namespace"`
}

type AIAgentKubernetesSource struct {
	AIAgentKubernetesSourceInput
	CreatedAt       time.Time  `json:"createdAt"`
	ObservedAt      *time.Time `json:"observedAt,omitempty"`
	DeploymentCount *int       `json:"deploymentCount,omitempty"`
	Active          bool       `json:"active"`
}

func (s *Store) CreateAIAgentKubernetesSource(ctx context.Context, ws, actor int64, in AIAgentKubernetesSourceInput, tokenHash string) (out AIAgentKubernetesSource, err error) {
	if !gatewayRuntimeID.MatchString(in.SourceID) || len(in.SourceID) > 80-len(agentKubernetesPrefix) ||
		!aiagentinventory.ValidNamespace(in.Namespace) || !securityHex(tokenHash, 64) {
		return out, ErrInvalid
	}
	in.SourceID = agentKubernetesPrefix + in.SourceID
	out.AIAgentKubernetesSourceInput, out.Active = in, true
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := runtimeOwner(ctx, tx, ws, actor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM plume.workspaces WHERE id=$1 FOR UPDATE`, ws); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM plume.ai_agent_kubernetes_sources WHERE workspace_id=$1`, ws).Scan(&count); err != nil {
			return err
		}
		if count >= 20 {
			return ErrInvalid
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO plume.ai_agent_kubernetes_sources(workspace_id,source_id,namespace,created_by,token_hash)
			VALUES($1,$2,$3,$4,$5) RETURNING created_at`,
			ws, in.SourceID, in.Namespace, actor, tokenHash).Scan(&out.CreatedAt); err != nil {
			return err
		}
		return identityAudit(ctx, tx, ws, actor, "agent.inventory_source_created", in.SourceID, map[string]string{"namespace": in.Namespace})
	})
	return out, storeError(err)
}

func (s *Store) RevokeAIAgentKubernetesSource(ctx context.Context, ws, actor int64, id string) error {
	return storeError(pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := runtimeOwner(ctx, tx, ws, actor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM plume.workspaces WHERE id=$1 FOR UPDATE`, ws); err != nil {
			return err
		}
		command, err := tx.Exec(ctx, `UPDATE plume.ai_agent_kubernetes_sources SET revoked_at=clock_timestamp()
			WHERE workspace_id=$1 AND source_id=$2 AND revoked_at IS NULL`, ws, id)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrNotFound
		}
		return identityAudit(ctx, tx, ws, actor, "agent.inventory_source_revoked", id, nil)
	}))
}

func (s *Store) ReceiveAIAgentKubernetesObservation(ctx context.Context, tokenHash string, in aiagentinventory.KubernetesObservation) error {
	if !securityHex(tokenHash, 64) || !aiagentinventory.ValidKubernetesObservation(in) {
		return ErrInvalid
	}
	return storeError(pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var ws, actor int64
		var id, namespace string
		var now time.Time
		var previousCount *int
		if err := tx.QueryRow(ctx, `SELECT workspace_id FROM plume.ai_agent_kubernetes_sources WHERE token_hash=$1 AND revoked_at IS NULL`, tokenHash).Scan(&ws); err != nil {
			return agentKubernetesCredentialError(err)
		}
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp() FROM plume.workspaces WHERE id=$1 FOR UPDATE`, ws).Scan(&now); err != nil {
			return agentKubernetesCredentialError(err)
		}
		if err := tx.QueryRow(ctx, `SELECT k.source_id,k.namespace,k.created_by,k.deployment_count
			FROM plume.ai_agent_kubernetes_sources k WHERE k.workspace_id=$1 AND k.token_hash=$2 AND k.revoked_at IS NULL
			AND EXISTS (SELECT 1 FROM plume.memberships m WHERE m.workspace_id=k.workspace_id AND m.user_id=k.created_by AND m.role='owner')`,
			ws, tokenHash).Scan(&id, &namespace, &actor, &previousCount); err != nil {
			return agentKubernetesCredentialError(err)
		}
		if in.Namespace != namespace {
			return ErrForbidden
		}
		saved, err := writeAIAgentInventorySnapshot(ctx, tx, ws, actor,
			AIAgentInventoryManifest{SourceID: id, ObservedAt: in.ObservedAt, Assets: in.Assets}, now, true)
		if err != nil {
			return err
		}
		if !saved {
			if previousCount == nil || *previousCount != in.DeploymentCount {
				return ErrConflict
			}
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE plume.ai_agent_kubernetes_sources SET deployment_count=$3 WHERE workspace_id=$1 AND source_id=$2`,
			ws, id, in.DeploymentCount)
		return err
	}))
}

func agentKubernetesCredentialError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAutomationUnauthorized
	}
	return err
}

func aiAgentKubernetesSources(ctx context.Context, tx pgx.Tx, ws int64) ([]AIAgentKubernetesSource, error) {
	rows, err := tx.Query(ctx, `SELECT k.source_id,k.namespace,k.created_at,s.observed_at,k.deployment_count,
		k.revoked_at IS NULL AND EXISTS (SELECT 1 FROM plume.memberships m WHERE m.workspace_id=k.workspace_id AND m.user_id=k.created_by AND m.role='owner')
		FROM plume.ai_agent_kubernetes_sources k LEFT JOIN plume.ai_agent_inventory_sources s
		ON s.workspace_id=k.workspace_id AND s.source_id=k.source_id
		WHERE k.workspace_id=$1 ORDER BY k.created_at DESC,k.source_id`, ws)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AIAgentKubernetesSource{}
	for rows.Next() {
		var item AIAgentKubernetesSource
		if err = rows.Scan(&item.SourceID, &item.Namespace, &item.CreatedAt, &item.ObservedAt, &item.DeploymentCount, &item.Active); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

package store

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aiagentinventory"
	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
	"github.com/jackc/pgx/v5"
)

const agentInventoryFreshness = 7 * 24 * time.Hour
const agentInventoryTaskLimit = 30

type AIAgentObservedAsset = aiagentinventory.Asset

type AIAgentInventoryManifest struct {
	SourceID   string                 `json:"sourceId"`
	ObservedAt time.Time              `json:"observedAt"`
	Assets     []AIAgentObservedAsset `json:"assets"`
}

type AIAgentInventorySource struct {
	AIAgentInventoryManifest
	ReceivedAt time.Time `json:"receivedAt"`
	ImportedBy int64     `json:"importedBy"`
	Stale      bool      `json:"stale"`
}

type AIAgentApplication struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	RequireTask       bool       `json:"requireTask"`
	Coverage          string     `json:"coverage"`
	LastReportAt      *time.Time `json:"lastReportAt,omitempty"`
	HasCurrentGateway bool       `json:"hasCurrentGateway"`
}

type AIAgentInventoryPath struct {
	Kind            string `json:"kind"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	KnowledgeBaseID string `json:"knowledgeBaseId,omitempty"`
	HighImpact      bool   `json:"highImpact,omitempty"`
	TaskRequired    bool   `json:"taskRequired,omitempty"`
	GatewayScoped   bool   `json:"gatewayScoped"`
}

type AIAgentPrincipal struct {
	ID        string     `json:"id"`
	Status    string     `json:"status"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

type AIAgentInventoryTask struct {
	ID                       string     `json:"id"`
	ParentID                 string     `json:"parentId,omitempty"`
	RootID                   string     `json:"rootId"`
	PrincipalID              string     `json:"principalId"`
	CreatedBy                *int64     `json:"createdBy,omitempty"`
	CredentialID             int64      `json:"credentialId"`
	WorkloadBindingID        *int64     `json:"workloadBindingId,omitempty"`
	WorkloadBindingRevision  *int64     `json:"workloadBindingRevision,omitempty"`
	CurrentCatalog           bool       `json:"currentCatalog"`
	Status                   string     `json:"status"`
	CreatedAt                time.Time  `json:"createdAt"`
	LastReceiptAt            *time.Time `json:"lastReceiptAt,omitempty"`
	LastReceiptSourceID      *int64     `json:"lastReceiptSourceId,omitempty"`
	LastReceiptAuditSequence *int64     `json:"lastReceiptAuditSequence,omitempty"`
	LastReceiptKind          string     `json:"lastReceiptKind,omitempty"`
	LastReceiptOutcome       string     `json:"lastReceiptOutcome,omitempty"`
}

type AIAgentInventoryDetail struct {
	ApplicationID  string                 `json:"applicationId"`
	PrincipalID    string                 `json:"principalId"`
	Principals     []AIAgentPrincipal     `json:"principals"`
	Paths          []AIAgentInventoryPath `json:"paths"`
	Tasks          []AIAgentInventoryTask `json:"tasks"`
	TasksTruncated bool                   `json:"tasksTruncated"`
}

type AIAgentInventory struct {
	CheckedAt     time.Time                 `json:"checkedAt"`
	CanImport     bool                      `json:"canImport"`
	CatalogDigest string                    `json:"catalogDigest,omitempty"`
	Applications  []AIAgentApplication      `json:"applications"`
	Sources       []AIAgentInventorySource  `json:"sources"`
	Kubernetes    []AIAgentKubernetesSource `json:"kubernetes"`
	Detail        *AIAgentInventoryDetail   `json:"detail,omitempty"`
}

// ImportAIAgentInventory only replaces one observation snapshot. Imported
// application references aid triage and never create catalog bindings.
func (s *Store) ImportAIAgentInventory(ctx context.Context, ws, actor int64, in AIAgentInventoryManifest) error {
	if strings.HasPrefix(in.SourceID, agentKubernetesPrefix) || !gatewayRuntimeID.MatchString(in.SourceID) ||
		in.ObservedAt.IsZero() || in.Assets == nil || len(in.Assets) > 100 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, asset := range in.Assets {
		if !gatewayRuntimeID.MatchString(asset.ID) || !securityText(asset.Name, 120, true) ||
			!gatewayRuntimeID.MatchString(asset.Platform) || !gatewayRuntimeID.MatchString(asset.Environment) ||
			!securityText(asset.Owner, 120, false) || asset.ApplicationID != "" && !gatewayRuntimeID.MatchString(asset.ApplicationID) ||
			seen[asset.ID] {
			return ErrInvalid
		}
		seen[asset.ID] = true
	}
	return storeError(pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := runtimeOwner(ctx, tx, ws, actor); err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp() FROM plume.workspaces WHERE id=$1 FOR UPDATE`, ws).Scan(&now); err != nil {
			return err
		}
		saved, err := writeAIAgentInventorySnapshot(ctx, tx, ws, actor, in, now, false)
		if err != nil || !saved {
			return err
		}
		return identityAudit(ctx, tx, ws, actor, "agent.inventory_imported", in.SourceID, map[string]any{
			"observedAt": in.ObservedAt, "items": len(in.Assets),
		})
	}))
}

// The caller holds the workspace lock for both manual and machine snapshots.
func writeAIAgentInventorySnapshot(ctx context.Context, tx pgx.Tx, ws, actor int64, in AIAgentInventoryManifest, now time.Time, machine bool) (bool, error) {
	in.ObservedAt = in.ObservedAt.UTC().Truncate(time.Microsecond)
	if in.ObservedAt.After(now.Add(5*time.Minute)) || in.ObservedAt.Before(now.Add(-30*24*time.Hour)) {
		return false, ErrInvalid
	}
	in.Assets = slices.Clone(in.Assets)
	slices.SortFunc(in.Assets, func(a, b AIAgentObservedAsset) int { return cmp.Compare(a.ID, b.ID) })
	var oldTime time.Time
	var oldAssets []AIAgentObservedAsset
	err := tx.QueryRow(ctx, `SELECT observed_at,assets FROM plume.ai_agent_inventory_sources WHERE workspace_id=$1 AND source_id=$2`, ws, in.SourceID).Scan(&oldTime, &oldAssets)
	switch {
	case err == nil && !in.ObservedAt.After(oldTime):
		if in.ObservedAt.Equal(oldTime) && slices.Equal(in.Assets, oldAssets) {
			return false, nil
		}
		return false, ErrConflict
	case errors.Is(err, pgx.ErrNoRows) && !machine:
		var count int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM plume.ai_agent_inventory_sources WHERE workspace_id=$1 AND source_id NOT LIKE 'k8s:%'`, ws).Scan(&count); err != nil {
			return false, err
		}
		if count >= 10 {
			return false, ErrInvalid
		}
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return false, err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO plume.ai_agent_inventory_sources(workspace_id,source_id,observed_at,imported_by,assets)
		VALUES($1,$2,$3,$4,$5)
		ON CONFLICT(workspace_id,source_id) DO UPDATE SET observed_at=EXCLUDED.observed_at,
			received_at=EXCLUDED.received_at, imported_by=EXCLUDED.imported_by, assets=EXCLUDED.assets`,
		ws, in.SourceID, in.ObservedAt, actor, in.Assets)
	return err == nil, err
}

func (s *Store) AIAgentInventory(ctx context.Context, ws, actor int64, applicationID, principalID string) (out AIAgentInventory, err error) {
	if applicationID != "" && !gatewayRuntimeID.MatchString(applicationID) ||
		principalID != "" && (applicationID == "" || !gatewayRuntimeID.MatchString(principalID)) {
		return out, ErrInvalid
	}
	out.Applications = []AIAgentApplication{}
	out.Sources = []AIAgentInventorySource{}
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		role, err := checkRole(ctx, tx, ws, actor, false)
		if err != nil {
			return err
		}
		if !checkEditor(role) && role != "reviewer" {
			return ErrForbidden
		}
		out.CanImport = role == "owner"
		if err = tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&out.CheckedAt); err != nil {
			return err
		}
		out.Sources, err = aiAgentInventorySources(ctx, tx, ws, out.CheckedAt)
		if err != nil {
			return err
		}
		out.Kubernetes, err = aiAgentKubernetesSources(ctx, tx, ws)
		if err != nil {
			return err
		}
		config, digest, err := publishedAISecurityCatalog(ctx, tx, ws)
		if errors.Is(err, ErrNotFound) && applicationID == "" {
			return nil
		}
		if err != nil {
			return err
		}
		out.CatalogDigest = digest
		gateway, err := gatewayConfig(ctx, tx, ws, "")
		if err != nil {
			return err
		}
		coverage, err := readAgentApplicationCoverage(ctx, tx, ws, digest, out.CheckedAt)
		if err != nil {
			return err
		}
		var chosen *aisecurity.Application
		for i := range config.Applications {
			app := &config.Applications[i]
			item := AIAgentApplication{ID: app.ID, Name: app.Name, RequireTask: app.RequireTask, Coverage: "disabled"}
			if gateway.Enabled && gateway.CatalogDigest == digest {
				link, ok := gatewayTaskApp(gateway, app.ID)
				item.HasCurrentGateway = app.Enabled && ok
				item.RequireTask = item.RequireTask || item.HasCurrentGateway && link.RequireTask
			}
			if c, observed := coverage[app.ID]; app.Enabled && observed {
				item.Coverage = "unverified"
				item.LastReportAt = c.LastReportAt
				if c.ExecutionReceipt {
					item.Coverage = "observed_execution"
				} else if c.RecentReport {
					item.Coverage = "reported"
				} else if c.LastReportAt != nil {
					item.Coverage = "stale"
				}
			} else if app.Enabled {
				item.Coverage = "unverified"
			}
			out.Applications = append(out.Applications, item)
			if app.ID == applicationID {
				chosen = app
			}
		}
		if applicationID == "" {
			return nil
		}
		if chosen == nil {
			return ErrNotFound
		}
		out.Detail, err = aiAgentInventoryDetail(config, gateway, digest, *chosen, principalID, out.CheckedAt)
		if err != nil {
			return err
		}
		out.Detail.Tasks, out.Detail.TasksTruncated, err = aiAgentInventoryTasks(ctx, tx, ws, applicationID, digest)
		return err
	})
	return out, storeError(err)
}

type agentApplicationCoverage struct {
	LastReportAt     *time.Time
	RecentReport     bool
	ExecutionReceipt bool
}

func readAgentApplicationCoverage(ctx context.Context, tx pgx.Tx, ws int64, digest string, now time.Time) (map[string]agentApplicationCoverage, error) {
	rows, err := tx.Query(ctx, `
		WITH sources AS (
			SELECT s.id,s.application_id,s.last_seen,COALESCE(s.last_seen BETWEEN $3 AND $4,false) AS recent
			FROM plume.ai_security_runtime_sources s
			WHERE s.workspace_id=$1 AND s.catalog_digest=$2 AND s.revoked_at IS NULL
				AND EXISTS (SELECT 1 FROM plume.memberships m
					WHERE m.workspace_id=s.workspace_id AND m.user_id=s.created_by AND m.role='owner')
		)
		SELECT s.application_id,max(s.last_seen),bool_or(s.recent),bool_or(s.recent AND EXISTS (
			SELECT 1 FROM plume.ai_security_runtime_events e WHERE e.source_id=s.id AND e.received_at BETWEEN $3 AND $4
				AND e.record->>'stage'='completed' AND e.record#>'{execution,attempted}'='true'::jsonb
				AND e.record#>>'{execution,outcome}' IN ('succeeded','failed','unknown','blocked_output')
		))
		FROM sources s GROUP BY s.application_id`, ws, digest, now.Add(-agentInventoryFreshness), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]agentApplicationCoverage{}
	for rows.Next() {
		var app string
		var coverage agentApplicationCoverage
		if err := rows.Scan(&app, &coverage.LastReportAt, &coverage.RecentReport, &coverage.ExecutionReceipt); err != nil {
			return nil, err
		}
		out[app] = coverage
	}
	return out, rows.Err()
}

func aiAgentInventorySources(ctx context.Context, tx pgx.Tx, ws int64, now time.Time) ([]AIAgentInventorySource, error) {
	rows, err := tx.Query(ctx, `SELECT s.source_id,s.observed_at,s.received_at,s.imported_by,s.assets,
		s.source_id LIKE 'k8s:%' AND (k.source_id IS NULL OR k.revoked_at IS NOT NULL OR NOT EXISTS
			(SELECT 1 FROM plume.memberships m WHERE m.workspace_id=k.workspace_id AND m.user_id=k.created_by AND m.role='owner'))
		FROM plume.ai_agent_inventory_sources s LEFT JOIN plume.ai_agent_kubernetes_sources k
		ON k.workspace_id=s.workspace_id AND k.source_id=s.source_id
		WHERE s.workspace_id=$1 ORDER BY s.received_at DESC,s.source_id`, ws)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AIAgentInventorySource{}
	for rows.Next() {
		var item AIAgentInventorySource
		var inactive bool
		if err := rows.Scan(&item.SourceID, &item.ObservedAt, &item.ReceivedAt, &item.ImportedBy, &item.Assets, &inactive); err != nil {
			return nil, err
		}
		item.Stale = inactive || !item.ObservedAt.After(now.Add(-agentInventoryFreshness))
		items = append(items, item)
	}
	return items, rows.Err()
}

func aiAgentInventoryDetail(config aisecurity.Config, gateway GatewayConfig, digest string, app aisecurity.Application, principalID string, now time.Time) (*AIAgentInventoryDetail, error) {
	out := &AIAgentInventoryDetail{ApplicationID: app.ID, PrincipalID: principalID, Principals: []AIAgentPrincipal{}, Paths: []AIAgentInventoryPath{}}
	leaseCurrent := func(expiry *time.Time) bool {
		return expiry == nil && !config.Policy.RequireAuthorizationLeases || expiry != nil && expiry.After(now)
	}
	var selectedStatus string
	for _, p := range config.Principals {
		if !slices.Contains(app.PrincipalIDs, p.ID) && !slices.Contains(p.ApplicationIDs, app.ID) {
			continue
		}
		status := "catalog_eligible"
		switch {
		case !app.Enabled || !p.Enabled:
			status = "disabled"
		case !slices.Contains(app.PrincipalIDs, p.ID) || !slices.Contains(p.ApplicationIDs, app.ID):
			status = "one_sided"
		case !leaseCurrent(p.AuthorizationExpiresAt):
			status = "lease_inactive"
		}
		out.Principals = append(out.Principals, AIAgentPrincipal{ID: p.ID, Status: status, ExpiresAt: p.AuthorizationExpiresAt})
		if p.ID == principalID {
			selectedStatus = status
		}
	}
	if principalID != "" && selectedStatus == "" {
		return nil, ErrNotFound
	}
	if selectedStatus != "catalog_eligible" {
		return out, nil
	}
	link, linked := gatewayTaskApp(gateway, app.ID)
	linked = linked && gateway.Enabled && gateway.CatalogDigest == digest && link.PrincipalID == principalID
	taskRequired := app.RequireTask || linked && link.RequireTask
	handlingCurrent := func(handling *aisecurity.DataHandling) bool {
		return !config.Policy.RequireDataHandling || handling != nil && handling.AuthorizationExpiresAt.After(now)
	}
	for _, m := range config.Models {
		if m.Enabled && slices.Contains(app.ModelIDs, m.ID) && slices.Contains(m.AllowedApplicationIDs, app.ID) &&
			slices.Contains(config.Policy.AllowedModelRegions, m.Region) && handlingCurrent(m.Handling) {
			out.Paths = append(out.Paths, AIAgentInventoryPath{Kind: "model", ID: m.ID, Name: m.Name, TaskRequired: taskRequired,
				GatewayScoped: linked && slices.Contains(link.ModelIDs, m.ID)})
		}
	}
	for _, t := range config.Tools {
		if t.Enabled && slices.Contains(app.ToolIDs, t.ID) && slices.Contains(t.AllowedApplicationIDs, app.ID) &&
			slices.Contains(t.AllowedPrincipalIDs, principalID) && len(t.Actions) > 0 && len(t.Targets) > 0 && handlingCurrent(t.Handling) {
			out.Paths = append(out.Paths, AIAgentInventoryPath{Kind: "tool", ID: t.ID, Name: t.Name, HighImpact: t.HighImpact,
				TaskRequired: taskRequired, GatewayScoped: linked && slices.Contains(link.ToolIDs, t.ID)})
		}
	}
	for _, d := range config.Documents {
		if d.Enabled && slices.Contains(app.DocumentIDs, d.ID) && slices.Contains(d.AllowedPrincipalIDs, principalID) &&
			leaseCurrent(d.AuthorizationExpiresAt) && (!config.Policy.RequirePinnedSourceContent || d.IntegrityDigest != "") &&
			(d.UsePolicy == nil || len(d.UsePolicy.AllowedPurposes) > 0) {
			out.Paths = append(out.Paths, AIAgentInventoryPath{Kind: "document", ID: d.ID, Name: d.Name, KnowledgeBaseID: d.KnowledgeBaseID,
				TaskRequired: taskRequired || d.UsePolicy != nil, GatewayScoped: linked && link.AllowRag})
		}
	}
	return out, nil
}

func aiAgentInventoryTasks(ctx context.Context, tx pgx.Tx, ws int64, applicationID, catalogDigest string) ([]AIAgentInventoryTask, bool, error) {
	rows, err := tx.Query(ctx, `
		WITH recent AS (
			SELECT * FROM plume.ai_gateway_tasks WHERE workspace_id=$1 AND application_id=$2
			ORDER BY created_at DESC,id DESC LIMIT $4
		)
		SELECT t.id,t.parent_task_id,t.root_task_id,t.principal_id,creator.actor_id,l.credential_id,
			c.workload_binding_id,c.workload_binding_revision,t.configuration->>'catalogDigest'=$3,
			CASE WHEN t.status='active' AND (t.configuration->>'expiresAt')::timestamptz<=now() THEN 'expired' ELSE t.status END,
			t.created_at,COALESCE(audit.occurred_at,receipt.received_at),
			CASE WHEN audit.sequence IS NULL THEN receipt.source_id END,audit.sequence,
			COALESCE(audit.kind,receipt.kind,''),COALESCE(audit.outcome,receipt.outcome,'')
		FROM recent t
		JOIN plume.ai_gateway_task_execution_leases l ON l.workspace_id=t.workspace_id AND l.task_id=t.id
		JOIN plume.ai_gateway_credentials c ON c.workspace_id=t.workspace_id AND c.id=l.credential_id
		LEFT JOIN LATERAL (
			SELECT actor_id FROM plume.ai_gateway_audit
			WHERE workspace_id=t.workspace_id AND action='gateway.task_created' AND target=t.id AND actor_id>0
			ORDER BY sequence LIMIT 1
		) creator ON true
		LEFT JOIN LATERAL (
			SELECT sequence,occurred_at,payload::jsonb#>>'{audit,decision,kind}' AS kind,
				payload::jsonb#>>'{audit,execution,outcome}' AS outcome
			FROM plume.ai_gateway_audit
			WHERE workspace_id=t.workspace_id AND action='gateway.task_step_completed' AND target=t.id
				AND t.configuration->>'catalogDigest'=$3 AND payload::jsonb#>>'{audit,decision,catalogDigest}'=$3
				AND payload::jsonb#>>'{audit,decision,principalId}'=t.principal_id
				AND payload::jsonb#>>'{audit,decision,taskScopeDigest}'=t.scope_digest
				AND payload::jsonb#>>'{audit,execution,outcome}' IN ('succeeded','failed','unknown','blocked_output')
			ORDER BY sequence DESC LIMIT 1
		) audit ON true
		LEFT JOIN LATERAL (
			SELECT e.received_at,e.source_id,e.record->'decision'->>'kind' AS kind,e.record->'execution'->>'outcome' AS outcome
			FROM plume.ai_security_runtime_sources s
			JOIN plume.ai_security_runtime_events e ON e.source_id=s.id
			WHERE s.workspace_id=t.workspace_id AND s.application_id=t.application_id AND s.catalog_digest=$3
				AND t.configuration->>'catalogDigest'=$3 AND s.revoked_at IS NULL
				AND e.record#>>'{decision,taskId}'=t.id AND e.record#>>'{decision,principalId}'=t.principal_id
				AND e.record#>>'{decision,taskScopeDigest}'=t.scope_digest
				AND e.record#>>'{decision,taskPurpose}'=t.configuration->>'purpose'
				AND e.record->>'stage'='completed' AND e.record#>>'{execution,outcome}' IN ('succeeded','failed','unknown','blocked_output')
				AND EXISTS (SELECT 1 FROM plume.memberships m
					WHERE m.workspace_id=s.workspace_id AND m.user_id=s.created_by AND m.role='owner')
			ORDER BY e.id DESC LIMIT 1
		) receipt ON audit.sequence IS NULL
		ORDER BY t.created_at DESC,t.id DESC`, ws, applicationID, catalogDigest, agentInventoryTaskLimit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := []AIAgentInventoryTask{}
	for rows.Next() {
		var t AIAgentInventoryTask
		if err := rows.Scan(&t.ID, &t.ParentID, &t.RootID, &t.PrincipalID, &t.CreatedBy, &t.CredentialID,
			&t.WorkloadBindingID, &t.WorkloadBindingRevision, &t.CurrentCatalog, &t.Status, &t.CreatedAt, &t.LastReceiptAt,
			&t.LastReceiptSourceID, &t.LastReceiptAuditSequence, &t.LastReceiptKind, &t.LastReceiptOutcome); err != nil {
			return nil, false, err
		}
		items = append(items, t)
	}
	return items[:min(len(items), agentInventoryTaskLimit)], len(items) > agentInventoryTaskLimit, rows.Err()
}

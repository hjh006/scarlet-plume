package store

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
	"github.com/jackc/pgx/v5"
)

type AIInventoryState struct {
	Enabled bool   `json:"enabled"`
	Version string `json:"version,omitempty"`
}

type AIInventoryEntry[T any] struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Draft     *T     `json:"draft,omitempty"`
	Published *T     `json:"published,omitempty"`
}

type AIInventoryApplicationState struct {
	AIInventoryState
	ModelIDs       []string `json:"modelIds"`
	ToolIDs        []string `json:"toolIds"`
	DocumentCount  int      `json:"documentCount"`
	PrincipalCount int      `json:"principalCount"`
}

type AIInventoryModelState struct {
	AIInventoryState
	Provider string `json:"provider"`
	Region   string `json:"region"`
}

type AIInventoryToolState struct {
	AIInventoryState
	Protocol         string `json:"protocol"`
	DefinitionPinned bool   `json:"definitionPinned"`
	HighImpact       bool   `json:"highImpact"`
	ActionCount      int    `json:"actionCount"`
}

type AIInventoryReceiptSummary struct {
	CurrentCount     int64      `json:"currentCount"`
	HistoricalCount  int64      `json:"historicalCount"`
	LastCurrentAt    *time.Time `json:"lastCurrentAt,omitempty"`
	LastHistoricalAt *time.Time `json:"lastHistoricalAt,omitempty"`
}

type AIInventoryActivity struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	AssetID        int64  `json:"assetId"`
	AssetOwnerTeam string `json:"assetOwnerTeam,omitempty"`
}

type AIApplicationCoverage struct {
	AuthorizedSources int64      `json:"authorizedSources"`
	LastReportAt      *time.Time `json:"lastReportAt,omitempty"`
	RecentReport      bool       `json:"recentReport"`
	ExecutionReceipt  bool       `json:"executionReceipt"`
	OutputHeldReceipt bool       `json:"outputHeldReceipt"`
}

type AIPublishedCoverage struct {
	WindowDays     int   `json:"windowDays"`
	PublishedApps  int64 `json:"publishedApps"`
	AuthorizedApps int64 `json:"authorizedApps"`
	ReportingApps  int64 `json:"reportingApps"`
	ExecutionApps  int64 `json:"executionApps"`
	OutputHeldApps int64 `json:"outputHeldApps"`
}

type AIInventoryApplication struct {
	AIInventoryEntry[AIInventoryApplicationState]
	Receipts      AIInventoryReceiptSummary `json:"receipts"`
	Activities    []AIInventoryActivity     `json:"activities"`
	ActivityCount int64                     `json:"activityCount"`
	Coverage      *AIApplicationCoverage    `json:"coverage,omitempty"`
}

type AISecurityInventory struct {
	DraftRevision     int64                                     `json:"draftRevision"`
	PublishedRevision int64                                     `json:"publishedRevision"`
	PublishedDigest   string                                    `json:"publishedDigest"`
	Applications      []AIInventoryApplication                  `json:"applications"`
	Models            []AIInventoryEntry[AIInventoryModelState] `json:"models"`
	Tools             []AIInventoryEntry[AIInventoryToolState]  `json:"tools"`
	Coverage          AIPublishedCoverage                       `json:"coverage"`
}

// AISecurityInventory reports configured assets and separately counts submitted
// source receipts. The activity examples, versions and receipt groups come
// from the same workspace snapshot.
func (s *Store) AISecurityInventory(ctx context.Context, ws, actor int64) (out AISecurityInventory, err error) {
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := checkRole(ctx, tx, ws, actor, false); err != nil {
			return err
		}
		draft, err := aiConfiguration(ctx, tx, ws, false)
		if err != nil {
			return err
		}
		var published aisecurity.Config
		out.DraftRevision = draft.Revision
		out.PublishedRevision = draft.PublishedRevision
		if draft.PublishedRevision > 0 {
			published, out.PublishedDigest, err = publishedAISecurityCatalog(ctx, tx, ws)
			if err != nil {
				return err
			}
		}
		apps := inventoryEntries(draft.Configuration.Applications, published.Applications, inventoryApplication)
		out.Applications = make([]AIInventoryApplication, 0, len(apps))
		out.Models = inventoryEntries(draft.Configuration.Models, published.Models, inventoryModel)
		out.Tools = inventoryEntries(draft.Configuration.Tools, published.Tools, inventoryTool)

		coverage, applicationCoverage, err := readAIPublishedCoverage(ctx, tx, ws, time.Now().UTC())
		if err != nil {
			return err
		}
		out.Coverage = coverage
		appIndices := make(map[string]int, len(apps))
		allIDs := make([]string, 0, len(apps))
		enabledPublishedIDs := make([]string, 0, len(apps))
		for _, app := range apps {
			appIndices[app.ID] = len(out.Applications)
			out.Applications = append(out.Applications, AIInventoryApplication{
				AIInventoryEntry: app,
				Activities:       []AIInventoryActivity{},
				Coverage:         applicationCoverage[app.ID],
			})
			allIDs = append(allIDs, app.ID)
			if app.Published != nil && app.Published.Enabled {
				enabledPublishedIDs = append(enabledPublishedIDs, app.ID)
			}
		}
		if len(allIDs) == 0 {
			return nil
		}
		if err := inventoryReceipts(ctx, tx, ws, &out, allIDs, appIndices); err != nil {
			return err
		}
		if len(enabledPublishedIDs) == 0 {
			return nil
		}
		return inventoryActivities(ctx, tx, ws, &out, enabledPublishedIDs, appIndices)
	})
	return out, storeError(err)
}

// readAIPublishedCoverage counts distinct enabled applications in the published
// catalog. Source reports are authorized for the current digest and describe
// executions they observed. They cannot establish coverage of other traffic.
func readAIPublishedCoverage(ctx context.Context, tx pgx.Tx, ws int64, asOf time.Time) (AIPublishedCoverage, map[string]*AIApplicationCoverage, error) {
	summary := AIPublishedCoverage{WindowDays: 7}
	applications := make(map[string]*AIApplicationCoverage)
	rows, err := tx.Query(ctx, `
		WITH apps AS (
			SELECT DISTINCT app->>'id' AS id,c.published_digest
			FROM plume.ai_security_configurations c
			CROSS JOIN LATERAL jsonb_array_elements(
				CASE WHEN jsonb_typeof(c.published_configuration->'applications')='array'
					THEN c.published_configuration->'applications' ELSE '[]'::jsonb END
			) AS configured(app)
			WHERE c.workspace_id=$1 AND c.published_revision>0 AND app->'enabled'='true'::jsonb AND app->>'id'<>''
		), sources AS (
			SELECT s.id,s.application_id,s.last_seen,s.last_seen BETWEEN $2 AND $3 AS recent
			FROM apps a JOIN plume.ai_security_runtime_sources s
			  ON s.workspace_id=$1 AND s.application_id=a.id AND s.catalog_digest=a.published_digest
			WHERE s.revoked_at IS NULL AND EXISTS (
				SELECT 1 FROM plume.memberships m
				WHERE m.workspace_id=s.workspace_id AND m.user_id=s.created_by AND m.role='owner'
			)
		), coverage AS (
			SELECT s.application_id,count(*) AS source_count,max(s.last_seen) AS last_report_at,
			    bool_or(s.recent) AS recent_report,bool_or(e.attempted) AS execution_receipt,
			    bool_or(e.output_held) AS output_held_receipt
			FROM sources s LEFT JOIN LATERAL (
				SELECT true AS attempted,bool_or(record#>>'{execution,outcome}'='blocked_output') AS output_held
				FROM plume.ai_security_runtime_events
				WHERE s.recent AND source_id=s.id AND received_at BETWEEN $2 AND $3
					AND record->>'stage'='completed' AND record#>'{execution,attempted}'='true'::jsonb
					AND record#>>'{execution,outcome}' IN ('succeeded','failed','unknown','blocked_output')
				HAVING count(*)>0
			) e ON true GROUP BY s.application_id
		)
		SELECT a.id,COALESCE(c.source_count,0),c.last_report_at,COALESCE(c.recent_report,false),
			COALESCE(c.execution_receipt,false),COALESCE(c.output_held_receipt,false)
		FROM apps a LEFT JOIN coverage c ON c.application_id=a.id
	`, ws, asOf.AddDate(0, 0, -summary.WindowDays), asOf)
	if err != nil {
		return summary, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		app := &AIApplicationCoverage{}
		if err := rows.Scan(&id, &app.AuthorizedSources, &app.LastReportAt, &app.RecentReport, &app.ExecutionReceipt, &app.OutputHeldReceipt); err != nil {
			return summary, nil, err
		}
		applications[id] = app
		summary.PublishedApps++
		if app.AuthorizedSources > 0 {
			summary.AuthorizedApps++
		}
		if app.RecentReport {
			summary.ReportingApps++
		}
		if app.ExecutionReceipt {
			summary.ExecutionApps++
		}
		if app.OutputHeldReceipt {
			summary.OutputHeldApps++
		}
	}
	return summary, applications, rows.Err()
}

func inventoryEntries[T, V any](draft, published []T, project func(T) (string, string, V)) []AIInventoryEntry[V] {
	byID := make(map[string]AIInventoryEntry[V], len(draft)+len(published))
	for _, item := range draft {
		id, name, state := project(item)
		byID[id] = AIInventoryEntry[V]{ID: id, Name: name, Draft: &state}
	}
	for _, item := range published {
		id, name, state := project(item)
		entry := byID[id]
		entry.ID, entry.Name, entry.Published = id, name, &state
		byID[id] = entry
	}
	out := make([]AIInventoryEntry[V], 0, len(byID))
	for _, entry := range byID {
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b AIInventoryEntry[V]) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func inventoryApplication(app aisecurity.Application) (string, string, AIInventoryApplicationState) {
	return app.ID, app.Name, AIInventoryApplicationState{
		AIInventoryState: AIInventoryState{Enabled: app.Enabled, Version: app.Version},
		ModelIDs:         append([]string{}, app.ModelIDs...),
		ToolIDs:          append([]string{}, app.ToolIDs...),
		DocumentCount:    len(app.DocumentIDs),
		PrincipalCount:   len(app.PrincipalIDs),
	}
}

func inventoryModel(model aisecurity.Model) (string, string, AIInventoryModelState) {
	return model.ID, model.Name, AIInventoryModelState{
		AIInventoryState: AIInventoryState{Enabled: model.Enabled, Version: model.Version},
		Provider:         model.Provider,
		Region:           model.Region,
	}
}

func inventoryTool(tool aisecurity.Tool) (string, string, AIInventoryToolState) {
	protocol := "json"
	pinned := false
	if tool.Protocol == "mcp_http" {
		protocol = tool.Protocol
		pinned = len(tool.Actions) > 0 && len(tool.DefinitionDigests) == len(tool.Actions)
		for _, action := range tool.Actions {
			pinned = pinned && securityHex(tool.DefinitionDigests[action], 64)
		}
	}
	return tool.ID, tool.Name, AIInventoryToolState{
		AIInventoryState: AIInventoryState{Enabled: tool.Enabled, Version: tool.Version},
		Protocol:         protocol,
		DefinitionPinned: pinned,
		HighImpact:       tool.HighImpact,
		ActionCount:      len(tool.Actions),
	}
}

func inventoryReceipts(ctx context.Context, tx pgx.Tx, ws int64, out *AISecurityInventory, ids []string, indices map[string]int) error {
	// The intake transaction inserts each replay-safe event and increments the
	// matching source counter together. Source revocation retains that history.
	rows, err := tx.Query(ctx, `
		SELECT application_id,
			COALESCE(sum(receipt_count) FILTER (WHERE catalog_digest=$2),0),
			COALESCE(sum(receipt_count) FILTER (WHERE catalog_digest<>$2),0),
			max(last_seen) FILTER (WHERE catalog_digest=$2),
			max(last_seen) FILTER (WHERE catalog_digest<>$2)
		FROM plume.ai_security_runtime_sources
		WHERE workspace_id=$1 AND application_id=ANY($3) AND receipt_count>0
		GROUP BY application_id`, ws, out.PublishedDigest, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var summary AIInventoryReceiptSummary
		if err := rows.Scan(&id, &summary.CurrentCount, &summary.HistoricalCount, &summary.LastCurrentAt, &summary.LastHistoricalAt); err != nil {
			return err
		}
		out.Applications[indices[id]].Receipts = summary
	}
	return rows.Err()
}

func inventoryActivities(ctx context.Context, tx pgx.Tx, ws int64, out *AISecurityInventory, ids []string, indices map[string]int) error {
	const examplesPerApp = 5
	rows, err := tx.Query(ctx, `
		WITH bindings AS (
			SELECT b.application_id,a.id,a.name,a.asset_id,assets.owner_team,
				row_number() OVER (PARTITION BY b.application_id ORDER BY a.id DESC) AS rank,
				count(*) OVER (PARTITION BY b.application_id) AS total
			FROM plume.ai_activity_applications b JOIN plume.activities a
				ON a.workspace_id=b.workspace_id AND a.asset_id=b.asset_id AND a.id=b.activity_id
			JOIN plume.assets ON assets.workspace_id=a.workspace_id AND assets.id=a.asset_id
			WHERE b.workspace_id=$1 AND b.catalog_digest=$2 AND b.activity_revision=a.revision
				AND a.kind='ai' AND b.application_id=ANY($3)
		)
		SELECT application_id,id,name,asset_id,owner_team,total FROM bindings WHERE rank<=$4
		ORDER BY application_id,id DESC`, ws, out.PublishedDigest, ids, examplesPerApp)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var appID string
		var activity AIInventoryActivity
		var total int64
		if err := rows.Scan(&appID, &activity.ID, &activity.Name, &activity.AssetID, &activity.AssetOwnerTeam, &total); err != nil {
			return err
		}
		app := &out.Applications[indices[appID]]
		app.Activities = append(app.Activities, activity)
		app.ActivityCount = total
	}
	return rows.Err()
}

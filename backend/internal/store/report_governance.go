package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

const reportGovernanceLimit = 50

type ReportGovernanceReference struct {
	ID           int64                   `json:"id"`
	Kind         string                  `json:"kind"`
	Title        string                  `json:"title"`
	Status       string                  `json:"status"`
	Revision     int64                   `json:"revision"`
	UpdatedAt    time.Time               `json:"updatedAt"`
	EvidenceRefs int                     `json:"evidenceRefs"`
	ReceiptRefs  int                     `json:"receiptRefs"`
	Checks       []ReportGovernanceCheck `json:"checks,omitempty"`
	checkIDs     []int64
}

type ReportGovernanceCheck struct {
	ID     int64  `json:"id"`
	Code   string `json:"code"`
	Status string `json:"status"`
}

type ReportGovernanceReferences struct {
	Items     []ReportGovernanceReference `json:"items"`
	Truncated bool                        `json:"truncated"`
	Basis     string                      `json:"basis"`
}

func readReportGovernanceReferences(ctx context.Context, tx pgx.Tx, workspaceID int64, report *ComplianceReport) error {
	if report.Scope.ActivityID == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `
		SELECT id, kind, input->>'title', status, revision, updated_at, jsonb_array_length(evidence),
		    CASE WHEN jsonb_typeof(input->'receipts') = 'array' THEN jsonb_array_length(input->'receipts') ELSE 0 END,
		    input->'checkIds'
		FROM plume.governance_ops_records
		WHERE workspace_id = $1 AND input->'activityId' = to_jsonb($2::bigint)
		ORDER BY id DESC LIMIT $3
	`, workspaceID, report.Scope.ActivityID, reportGovernanceLimit+1)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReportGovernanceReference, error) {
		var item ReportGovernanceReference
		err := row.Scan(&item.ID, &item.Kind, &item.Title, &item.Status, &item.Revision, &item.UpdatedAt, &item.EvidenceRefs, &item.ReceiptRefs, &item.checkIDs)
		return item, err
	})
	if err != nil || len(items) == 0 {
		return err
	}
	truncated := len(items) > reportGovernanceLimit
	items = items[:min(len(items), reportGovernanceLimit)]
	if report.Scope.Activity != nil && report.Scope.Activity.Kind == "ai" {
		if err := readReportIncidentChecks(ctx, tx, workspaceID, *report.Scope.Activity, items); err != nil {
			return err
		}
	}
	report.GovernanceReferences = &ReportGovernanceReferences{
		Items:     items,
		Truncated: truncated,
		Basis:     "按处理活动列示直接关联的治理记录及报告生成时的修订和状态。证据和用途回执的引用范围见相应办理记录。",
	}
	return nil
}

func readReportIncidentChecks(ctx context.Context, tx pgx.Tx, workspaceID int64, activity Activity, items []ReportGovernanceReference) error {
	var ids []int64
	for _, item := range items {
		if item.Kind == "incident" {
			ids = append(ids, item.checkIDs...)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `
		SELECT id, requirement_code, status FROM plume.checks
		WHERE workspace_id=$1 AND asset_id=$2 AND (activity_id=$3 OR activity_id IS NULL) AND id=ANY($4)
	`, workspaceID, activity.AssetID, activity.ID, ids)
	if err != nil {
		return err
	}
	checks := map[int64]ReportGovernanceCheck{}
	defer rows.Close()
	for rows.Next() {
		var check ReportGovernanceCheck
		if err := rows.Scan(&check.ID, &check.Code, &check.Status); err != nil {
			return err
		}
		checks[check.ID] = check
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range items {
		if items[i].Kind == "incident" {
			for _, id := range items[i].checkIDs {
				if check, ok := checks[id]; ok {
					items[i].Checks = append(items[i].Checks, check)
				}
			}
		}
	}
	return nil
}

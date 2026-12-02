package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

var securityOverviewZone = time.FixedZone("UTC+08:00", 8*60*60)

type SecurityOverview struct {
	GeneratedAt time.Time              `json:"generatedAt"`
	WindowDays  int                    `json:"windowDays"`
	Timezone    string                 `json:"timezone"`
	Counts      SecurityOverviewCounts `json:"counts"`
	AICoverage  AIPublishedCoverage    `json:"aiCoverage"`
	Trend       []SecurityOverviewDay  `json:"trend"`
}

type SecurityOverviewCounts struct {
	SecurityOverviewPeriodCounts
	Checks                int64 `json:"checks"`
	VerifiedChecks        int64 `json:"verifiedChecks"`
	PendingClassification int64 `json:"pendingClassification"`
	OpenRuntimeFindings   int64 `json:"openRuntimeFindings"`
	PendingApprovals      int64 `json:"pendingApprovals"`
	AppliedControls       int64 `json:"appliedControls"`
	OverdueRisks          int64 `json:"overdueRisks"`
	AIApplications        int64 `json:"aiApplications"`
	AIModels              int64 `json:"aiModels"`
	AITools               int64 `json:"aiTools"`
	AIDocuments           int64 `json:"aiDocuments"`
	PublishedRevision     int64 `json:"publishedRevision"`
	ActiveRuntimeSources  int64 `json:"activeRuntimeSources"`
	EndpointReports       int64 `json:"endpointReports"`
	FreshEndpointReports  int64 `json:"freshEndpointReports"`
}

type SecurityOverviewPeriodCounts struct {
	Allowed        int64 `json:"allowed"`
	Denied         int64 `json:"denied"`
	OtherDecisions int64 `json:"otherDecisions"`
	Events         int64 `json:"events"`
}

type SecurityOverviewDay struct {
	Day string `json:"day"`
	SecurityOverviewPeriodCounts
}

// SecurityOverview gives workspace state and reporting activity. Daily numbers
// use receipt time in UTC+08:00 and include the current, partial calendar day.
func (s *Store) SecurityOverview(ctx context.Context, workspaceID, actorID int64, days int) (SecurityOverview, error) {
	if days != 7 && days != 30 {
		return SecurityOverview{}, ErrInvalid
	}
	out := SecurityOverview{WindowDays: days, Timezone: securityOverviewZone.String()}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := checkRole(ctx, tx, workspaceID, actorID, false); err != nil {
			return err
		}
		out.GeneratedAt = time.Now().UTC()
		coverage, _, err := readAIPublishedCoverage(ctx, tx, workspaceID, out.GeneratedAt)
		if err != nil {
			return err
		}
		out.AICoverage = coverage
		local := out.GeneratedAt.In(securityOverviewZone)
		today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, securityOverviewZone)
		start := today.AddDate(0, 0, 1-days)
		base, err := readOverviewCounts(ctx, tx, workspaceID)
		if err != nil {
			return err
		}
		counts := &out.Counts
		counts.Checks, counts.VerifiedChecks = base.Checks, base.Verified
		counts.PendingClassification, counts.OpenRuntimeFindings = base.PendingClassification, base.OpenRuntimeFindings
		if err := tx.QueryRow(ctx, `
			WITH catalog AS (SELECT configuration, published_revision, published_digest FROM plume.ai_security_configurations WHERE workspace_id=$1)
			SELECT count(*) FILTER (WHERE status='proposed'), count(*) FILTER (WHERE status='applied'),
				(SELECT count(*) FROM (
					SELECT DISTINCT ON (finding_id) finding_id, due_date FROM plume.runtime_risk_triage
					WHERE workspace_id=$1 ORDER BY finding_id, revision DESC
				) t JOIN plume.runtime_findings f ON f.workspace_id=$1 AND f.id=t.finding_id
				JOIN plume.checks c ON c.workspace_id=f.workspace_id AND c.id=f.check_id
				WHERE t.due_date<$2::text::date AND c.status<>'verified'),
				COALESCE((SELECT CASE WHEN jsonb_typeof(configuration->'applications')='array' THEN jsonb_array_length(configuration->'applications') END FROM catalog),0),
				COALESCE((SELECT CASE WHEN jsonb_typeof(configuration->'models')='array' THEN jsonb_array_length(configuration->'models') END FROM catalog),0),
				COALESCE((SELECT CASE WHEN jsonb_typeof(configuration->'tools')='array' THEN jsonb_array_length(configuration->'tools') END FROM catalog),0),
				COALESCE((SELECT CASE WHEN jsonb_typeof(configuration->'documents')='array' THEN jsonb_array_length(configuration->'documents') END FROM catalog),0),
				COALESCE((SELECT published_revision FROM catalog),0),
				(SELECT count(*) FROM plume.ai_security_runtime_sources s JOIN catalog c ON c.published_digest=s.catalog_digest
					WHERE s.workspace_id=$1 AND s.revoked_at IS NULL AND EXISTS (
						SELECT 1 FROM plume.memberships m WHERE m.workspace_id=s.workspace_id AND m.user_id=s.created_by AND m.role='owner')),
				(SELECT count(*) FROM plume.ai_endpoint_inventory WHERE workspace_id=$1 AND observed_at>=$3),
				(SELECT count(*) FROM plume.ai_endpoint_inventory i JOIN plume.operations_sources s
					ON s.id=i.source_id AND s.workspace_id=i.workspace_id
					WHERE i.workspace_id=$1 AND i.observed_at BETWEEN $4 AND $5 AND s.revoked_at IS NULL AND EXISTS (
						SELECT 1 FROM plume.memberships m WHERE m.workspace_id=s.workspace_id AND m.user_id=s.actor_id AND m.role='owner'))
			FROM plume.control_actions WHERE workspace_id=$1
		`, workspaceID, today.Format(time.DateOnly), out.GeneratedAt.Add(-endpointAIRetention),
			out.GeneratedAt.Add(-endpointAIFreshAge), out.GeneratedAt).Scan(
			&counts.PendingApprovals, &counts.AppliedControls, &counts.OverdueRisks,
			&counts.AIApplications, &counts.AIModels, &counts.AITools, &counts.AIDocuments, &counts.PublishedRevision,
			&counts.ActiveRuntimeSources, &counts.EndpointReports, &counts.FreshEndpointReports,
		); err != nil {
			return err
		}
		// Keep only policy decisions. Deduplicate using the same key as the
		// receipt investigation and put contradictory outcomes in OtherDecisions.
		rows, err := tx.Query(ctx, `
			WITH decisions AS (
				SELECT min(e.received_at) AS first_received,
					CASE WHEN min(e.record->'decision'->>'outcome')=max(e.record->'decision'->>'outcome')
						THEN min(e.record->'decision'->>'outcome') END AS outcome
				FROM plume.ai_security_runtime_sources s JOIN plume.ai_security_runtime_events e ON e.source_id=s.id
				WHERE s.workspace_id=$1 AND e.record->>'stage'='decision' AND e.received_at >= $2 AND e.received_at <= $3
				GROUP BY e.source_id, e.record->>'requestId', e.record->'decision'->>'requestDigest',
					e.record->'decision'->>'catalogDigest', COALESCE(e.record->>'attemptId','')
			), daily_decisions AS (
				SELECT date_bin('1 day',first_received,$2) AS day,
					count(*) FILTER (WHERE outcome='allow') AS allowed,
					count(*) FILTER (WHERE outcome='deny') AS denied,
					count(*) FILTER (WHERE outcome IS NULL OR outcome NOT IN ('allow','deny')) AS other_decisions
				FROM decisions GROUP BY 1
			), daily_events AS (
				SELECT date_bin('1 day',created_at,$2) AS day,count(*) AS events
				FROM plume.operations_security_events
				WHERE workspace_id=$1 AND created_at >= $2 AND created_at <= $3 GROUP BY 1
			), days AS (
				SELECT $2::timestamptz + d * interval '24 hours' AS day FROM generate_series(0,$4::int-1) d
			)
			SELECT days.day,COALESCE(d.allowed,0),COALESCE(d.denied,0),COALESCE(d.other_decisions,0),COALESCE(e.events,0)
			FROM days LEFT JOIN daily_decisions d USING(day) LEFT JOIN daily_events e USING(day)
			ORDER BY days.day
		`, workspaceID, start, out.GeneratedAt, days)
		if err != nil {
			return err
		}
		out.Trend, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (SecurityOverviewDay, error) {
			var day SecurityOverviewDay
			var bucket time.Time
			if err := row.Scan(&bucket, &day.Allowed, &day.Denied, &day.OtherDecisions, &day.Events); err != nil {
				return day, err
			}
			day.Day = bucket.In(securityOverviewZone).Format(time.DateOnly)
			counts.Allowed += day.Allowed
			counts.Denied += day.Denied
			counts.OtherDecisions += day.OtherDecisions
			counts.Events += day.Events
			return day, nil
		})
		return err
	})
	return out, storeError(err)
}

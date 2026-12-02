package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const hostProtectionFreshness = 10 * time.Minute

type HostProtectionSnapshot struct {
	NodeRef            string                   `json:"nodeRef"`
	AssetID            int64                    `json:"assetId,omitempty"`
	ObservedAt         time.Time                `json:"observedAt"`
	Fleet              HostProtectionFleet      `json:"fleet"`
	Exposures          []HostProtectionExposure `json:"exposures"`
	ExposuresTruncated bool                     `json:"exposuresTruncated,omitempty"`
}

type HostProtectionFleet struct {
	Status      string    `json:"status"`
	Trust       string    `json:"trust"`
	LastSeen    time.Time `json:"lastSeen"`
	FailedCheck int       `json:"failedCheck"`
	Loaded      int       `json:"loaded"`
	SetSHA256   string    `json:"setSha256,omitempty"`
	Generation  *int64    `json:"generation,omitempty"`
	LastSeq     *int64    `json:"lastSeq,omitempty"`
	HeadSeq     *int64    `json:"headSeq,omitempty"`
}

type HostProtectionExposure struct {
	Advisory         string `json:"advisory"`
	Source           string `json:"source"`
	Severity         string `json:"severity"`
	Exposure         string `json:"exposure"`
	Binding          string `json:"binding"`
	SBOMStale        bool   `json:"sbomStale"`
	UpatchID         string `json:"upatchId,omitempty"`
	AppliedOperation string `json:"appliedOperation,omitempty"`
	NextOperation    string `json:"nextOperation,omitempty"`
	AppliedSequence  int64  `json:"appliedSequence,omitempty"`
	NextSequence     int64  `json:"nextSequence,omitempty"`
	ShieldLink       string `json:"shieldLink,omitempty"`
	NextShields      bool   `json:"nextShields"`
}

type HostProtectionNode struct {
	SourceID           int64                    `json:"sourceId"`
	Source             string                   `json:"source"`
	SourceRevokedAt    *time.Time               `json:"sourceRevokedAt,omitempty"`
	AssetID            int64                    `json:"assetId,omitempty"`
	ObservedAt         time.Time                `json:"observedAt"`
	ReceivedAt         time.Time                `json:"receivedAt"`
	Fleet              HostProtectionFleet      `json:"fleet"`
	Exposures          []HostProtectionExposure `json:"exposures"`
	ExposuresTruncated bool                     `json:"exposuresTruncated,omitempty"`
	Fresh              bool                     `json:"fresh"`
}

func (input *HostProtectionSnapshot) valid(now time.Time) bool {
	input.ObservedAt = input.ObservedAt.UTC().Truncate(time.Microsecond)
	input.Fleet.LastSeen = input.Fleet.LastSeen.UTC().Truncate(time.Microsecond)
	fleet := input.Fleet
	if !digestPattern.MatchString(input.NodeRef) || input.AssetID < 0 ||
		input.ObservedAt.Before(now.Add(-48*time.Hour)) || input.ObservedAt.After(now.Add(5*time.Minute)) ||
		fleet.LastSeen.IsZero() || fleet.LastSeen.After(input.ObservedAt.Add(time.Second)) ||
		!slices.Contains([]string{"untrusted", "enrolled"}, fleet.Trust) || fleet.Loaded < 0 ||
		fleet.Loaded > 1<<53-1 || (fleet.SetSHA256 != "" && !digestPattern.MatchString(fleet.SetSHA256)) {
		return false
	}
	switch fleet.Status {
	case "healthy":
		if fleet.FailedCheck != 0 {
			return false
		}
	case "unhealthy":
		if fleet.FailedCheck < 3 || fleet.FailedCheck > 7 {
			return false
		}
	case "stale":
		if fleet.FailedCheck != 2 {
			return false
		}
	default:
		return false
	}
	for _, value := range []*int64{fleet.Generation, fleet.LastSeq, fleet.HeadSeq} {
		if value != nil && (*value < 0 || *value > 1<<53-1) {
			return false
		}
	}
	if len(input.Exposures) > 64 || (input.ExposuresTruncated && len(input.Exposures) != 64) {
		return false
	}
	for _, exposure := range input.Exposures {
		if !exposure.valid() || (exposure.Source == "none" && len(input.Exposures) != 1) {
			return false
		}
	}
	if input.Exposures == nil {
		input.Exposures = []HostProtectionExposure{}
	}
	return true
}

func (e HostProtectionExposure) valid() bool {
	if !slices.Contains([]string{"verified", "declared", "root_mismatch", "no_sbom", "no_image"}, e.Binding) ||
		(e.UpatchID != "" && !operationsKey.MatchString(e.UpatchID)) ||
		!slices.Contains([]string{"", "none", "fixes", "manual"}, e.ShieldLink) ||
		!slices.Contains([]string{"", "add", "delete"}, e.AppliedOperation) ||
		!slices.Contains([]string{"", "add", "delete"}, e.NextOperation) ||
		e.AppliedSequence < 0 || e.AppliedSequence > 1<<53-1 || e.NextSequence < 0 || e.NextSequence > 1<<53-1 ||
		(e.AppliedSequence == 0) != (e.AppliedOperation == "") ||
		(e.NextSequence == 0) != (e.NextOperation == "") ||
		e.NextShields && e.NextOperation != "add" ||
		e.UpatchID == "" && (e.AppliedSequence != 0 || e.NextSequence != 0 || (e.ShieldLink != "" && e.ShieldLink != "none")) {
		return false
	}
	if e.Source == "none" {
		return e.Advisory == "" && e.Severity == "" && (e.Exposure == "none" || e.Exposure == "unknown") &&
			e.UpatchID == "" && e.AppliedSequence == 0 && e.NextSequence == 0 &&
			e.AppliedOperation == "" && e.NextOperation == "" && !e.NextShields && (e.ShieldLink == "" || e.ShieldLink == "none")
	}
	return (e.Source == "kernel" || e.Source == "sbom") && operationsKey.MatchString(e.Advisory) &&
		slices.Contains([]string{"critical", "high", "medium", "low", "unknown"}, e.Severity) &&
		slices.Contains([]string{"shielded", "shield_pending", "shield_module_absent", "shield_excludes_node", "shield_withdrawn", "exposed_no_shield", "unknown"}, e.Exposure)
}

func (s *Store) ReceiveHostProtectionSnapshot(ctx context.Context, digest string, input HostProtectionSnapshot) (EndpointAIReceipt, error) {
	var receipt EndpointAIReceipt
	if !input.valid(time.Now()) {
		return receipt, ErrInvalid
	}
	reportDigest := assessmentDigest(input)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		source, workspace, _, err := operationsSourceActor(ctx, tx, "security_events", digest)
		if err != nil {
			return err
		}
		var previous HostProtectionSnapshot
		var received time.Time
		var previousDigest string
		err = tx.QueryRow(ctx, `SELECT report,received_at,report_digest FROM plume.shirudo_nodes WHERE source_id=$1`, source.ID).
			Scan(&previous, &received, &previousDigest)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if input.NodeRef != previous.NodeRef || input.ObservedAt.Before(previous.ObservedAt) || input.Fleet.LastSeen.Before(previous.Fleet.LastSeen) {
				return ErrConflict
			}
			if input.ObservedAt.Equal(previous.ObservedAt) {
				if reportDigest != previousDigest {
					return ErrConflict
				}
				receipt = EndpointAIReceipt{ReceivedAt: received, Replayed: true}
				return nil
			}
		}
		if input.AssetID > 0 {
			var found bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM plume.assets WHERE workspace_id=$1 AND id=$2)`, workspace, input.AssetID).Scan(&found); err != nil {
				return err
			}
			if !found {
				return ErrNotFound
			}
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO plume.shirudo_nodes (workspace_id,source_id,node_ref,observed_at,report_digest,report)
			VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT(source_id) DO UPDATE
			SET observed_at=EXCLUDED.observed_at, received_at=clock_timestamp(),
			    report_digest=EXCLUDED.report_digest, report=EXCLUDED.report RETURNING received_at
		`, workspace, source.ID, input.NodeRef, input.ObservedAt, reportDigest, input).Scan(&receipt.ReceivedAt); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE plume.operations_sources SET last_seen=$2 WHERE id=$1`, source.ID, receipt.ReceivedAt)
		return err
	})
	return receipt, storeError(err)
}

func (s *Store) ListHostProtectionNodes(ctx context.Context, workspace, actor int64) ([]HostProtectionNode, bool, error) {
	const limit = 100
	items := []HostProtectionNode{}
	hasMore := false
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := checkRole(ctx, tx, workspace, actor, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT n.source_id, s.name, s.revoked_at, n.received_at, n.report
			FROM plume.shirudo_nodes n
			JOIN plume.operations_sources s ON (s.workspace_id,s.id)=(n.workspace_id,n.source_id)
			WHERE n.workspace_id=$1 ORDER BY n.observed_at DESC,n.source_id DESC LIMIT $2
		`, workspace, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		cutoff := time.Now().Add(-hostProtectionFreshness)
		for rows.Next() {
			if len(items) == limit {
				hasMore = true
				break
			}
			var node HostProtectionNode
			var report HostProtectionSnapshot
			if err := rows.Scan(&node.SourceID, &node.Source, &node.SourceRevokedAt, &node.ReceivedAt, &report); err != nil {
				return err
			}
			node.AssetID, node.ObservedAt, node.Fleet = report.AssetID, report.ObservedAt, report.Fleet
			node.Exposures, node.ExposuresTruncated = report.Exposures, report.ExposuresTruncated
			node.Fresh = node.SourceRevokedAt == nil && node.Fleet.Status != "stale" && node.ObservedAt.After(cutoff) && node.Fleet.LastSeen.After(cutoff)
			items = append(items, node)
		}
		return rows.Err()
	})
	return items, hasMore, storeError(err)
}

// OperationsRuleLabel renders legacy host signal codes without changing their stored identity.
func OperationsRuleLabel(rule string) string {
	switch rule {
	case "shirudo:status:tampered":
		return "主机防护状态疑似篡改"
	case "shirudo:status:lsm-off":
		return "内核安全模块未启用"
	case "shirudo:status:degraded":
		return "主机防护降级"
	case "shirudo:kernel-obs.priv":
		return "内核凭据异常"
	case "shirudo:kernel-obs.file":
		return "监测到文件以写入模式打开"
	default:
		if strings.HasPrefix(rule, "shirudo:") {
			return "主机防护信号"
		}
		return rule
	}
}

// OperationsCheckNoteLabel handles previously generated notes in printable reports.
func OperationsCheckNoteLabel(note string) string {
	const prefix = "外部安全信号："
	const suffix = "。该结果为已授权来源的声明，需结合范围和证据复核。"
	if strings.HasPrefix(note, prefix) && strings.HasSuffix(note, suffix) {
		rule := strings.TrimSuffix(strings.TrimPrefix(note, prefix), suffix)
		return prefix + OperationsRuleLabel(rule) + suffix
	}
	return note
}

// OperationsEvidenceSummaryLabel handles the rule slot in legacy automatic evidence.
func OperationsEvidenceSummaryLabel(summary string) string {
	const ruleMarker = " · 规则 "
	const categoryMarker = " · 类别 "
	if !strings.HasPrefix(summary, "来源声明 ") || !strings.HasSuffix(summary, "。原始日志未上传。") {
		return summary
	}
	index := strings.LastIndex(summary, ruleMarker)
	if index < 0 {
		return summary
	}
	start := index + len(ruleMarker)
	rule, rest, found := strings.Cut(summary[start:], categoryMarker)
	if !found {
		return summary
	}
	return summary[:start] + OperationsRuleLabel(rule) + categoryMarker + rest
}

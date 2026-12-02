package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hjh006/scarlet-plume/backend/pkg/aiendpointdiscovery"
	"github.com/jackc/pgx/v5"
)

type EndpointAIReview struct {
	Revision       int64      `json:"revision"`
	Status         string     `json:"status"`
	Reason         string     `json:"reason"`
	Owner          string     `json:"owner"`
	ReviewedAt     time.Time  `json:"reviewedAt"`
	ExceptionUntil *time.Time `json:"exceptionUntil,omitempty"`
	StaleReason    string     `json:"staleReason,omitempty"`
}

type EndpointAIReviewInput struct {
	SourceID         int64      `json:"sourceId"`
	DeviceRef        string     `json:"deviceRef"`
	Kind             string     `json:"kind"`
	ItemKey          string     `json:"itemKey"`
	MarkerDigest     string     `json:"markerDigest,omitempty"`
	ObservedAt       time.Time  `json:"observedAt"`
	ExpectedRevision int64      `json:"expectedRevision"`
	Status           string     `json:"status"`
	Reason           string     `json:"reason"`
	ExceptionUntil   *time.Time `json:"exceptionUntil,omitempty"`
}

const endpointAIReviewLimit = 520

func (s *Store) ReviewEndpointAI(ctx context.Context, ws, actor int64, in EndpointAIReviewInput) error {
	in.Reason = strings.TrimSpace(in.Reason)
	now := time.Now()
	_, refErr := hex.DecodeString(in.DeviceRef)
	if in.SourceID < 1 || len(in.DeviceRef) != 64 || refErr != nil || strings.ToLower(in.DeviceRef) != in.DeviceRef ||
		(in.Kind != "tool" && in.Kind != "skill") || len(in.ItemKey) == 0 || len(in.ItemKey) > 100 ||
		in.ObservedAt.IsZero() || in.ExpectedRevision < 0 || utf8.RuneCountInString(in.Reason) < 3 ||
		utf8.RuneCountInString(in.Reason) > 300 || strings.IndexFunc(in.Reason, unicode.IsControl) >= 0 ||
		(in.Status != "approved" && in.Status != "risk" && in.Status != "exception") ||
		(in.Status == "exception") != (in.ExceptionUntil != nil) {
		return ErrInvalid
	}
	if in.ExceptionUntil != nil && (!in.ExceptionUntil.After(now) || in.ExceptionUntil.After(now.Add(90*24*time.Hour))) {
		return ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		role, err := checkRole(ctx, tx, ws, actor, true)
		if err != nil {
			return err
		}
		if !checkEditor(role) {
			return ErrForbidden
		}
		var active bool
		if err := tx.QueryRow(ctx, `
			SELECT revoked_at IS NULL AND EXISTS (SELECT 1 FROM plume.memberships m
				WHERE m.workspace_id=s.workspace_id AND m.user_id=s.actor_id AND m.role='owner')
			FROM plume.operations_sources s
			WHERE s.workspace_id=$1 AND s.id=$2 AND s.kind='security_events' FOR SHARE
		`, ws, in.SourceID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return ErrConflict
		}
		var observed time.Time
		var report aiendpointdiscovery.Report
		if err := tx.QueryRow(ctx, `
			SELECT observed_at,report FROM plume.ai_endpoint_inventory
			WHERE workspace_id=$1 AND source_id=$2 AND device_ref=$3 FOR UPDATE
		`, ws, in.SourceID, in.DeviceRef).Scan(&observed, &report); err != nil {
			return err
		}
		if !observed.Equal(in.ObservedAt) || observed.Before(time.Now().Add(-endpointAIFreshAge)) {
			return ErrConflict
		}
		digest, found := endpointAIReviewTarget(report, in.Kind, in.ItemKey)
		if !found {
			return ErrNotFound
		}
		if in.MarkerDigest != digest {
			return ErrConflict
		}
		if in.Kind == "skill" && digest == "" && in.Status != "risk" {
			return ErrInvalid
		}
		var revision int64
		err = tx.QueryRow(ctx, `
			SELECT revision FROM plume.ai_endpoint_reviews
			WHERE source_id=$1 AND device_ref=$2 AND kind=$3 AND item_key=$4
		`, in.SourceID, in.DeviceRef, in.Kind, in.ItemKey).Scan(&revision)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if revision != in.ExpectedRevision {
			return ErrConflict
		}
		if revision == 0 {
			var count int
			if err := tx.QueryRow(ctx, `
				SELECT count(*) FROM plume.ai_endpoint_reviews WHERE source_id=$1 AND device_ref=$2
			`, in.SourceID, in.DeviceRef).Scan(&count); err != nil {
				return err
			}
			if count >= endpointAIReviewLimit {
				return ErrRuntimeLimit
			}
		}
		if _, err = tx.Exec(ctx, `
			INSERT INTO plume.ai_endpoint_reviews (workspace_id,source_id,device_ref,kind,item_key,marker_digest,
				revision,status,reason,exception_until,reviewed_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (source_id,device_ref,kind,item_key) DO UPDATE SET
				marker_digest=EXCLUDED.marker_digest,revision=EXCLUDED.revision,status=EXCLUDED.status,
				reason=EXCLUDED.reason,exception_until=EXCLUDED.exception_until,reviewed_by=EXCLUDED.reviewed_by,
				reviewed_at=clock_timestamp()
		`, ws, in.SourceID, in.DeviceRef, in.Kind, in.ItemKey, digest, revision+1, in.Status, in.Reason,
			in.ExceptionUntil, actor); err != nil {
			return err
		}
		target := fmt.Sprintf("%d/%s/%s/%s", in.SourceID, in.DeviceRef, in.Kind, in.ItemKey)
		return identityAudit(ctx, tx, ws, actor, "endpoint_ai_review", target,
			map[string]any{"revision": revision + 1, "status": in.Status, "markerDigest": digest, "exceptionUntil": in.ExceptionUntil})
	})
	return storeError(err)
}

func endpointAIReviewTarget(report aiendpointdiscovery.Report, kind, key string) (string, bool) {
	if kind == "tool" {
		for _, tool := range report.Tools {
			if tool == key {
				return "", true
			}
		}
		return "", false
	}
	for _, skill := range report.Skills {
		if endpointSkillKey(skill) == key {
			return skill.MarkerDigest, true
		}
	}
	return "", false
}

func endpointAIReviews(ctx context.Context, tx pgx.Tx, ws int64, out *EndpointAIInventory) error {
	if len(out.Items) == 0 {
		return nil
	}
	type device struct {
		source int64
		ref    string
	}
	items := make(map[device]*EndpointAIObservation, len(out.Items))
	sources, refs := make([]int64, 0, len(out.Items)), make([]string, 0, len(out.Items))
	for i := range out.Items {
		item := &out.Items[i]
		items[device{item.SourceID, item.DeviceRef}] = item
		sources, refs = append(sources, item.SourceID), append(refs, item.DeviceRef)
	}
	rows, err := tx.Query(ctx, `
		SELECT r.source_id,r.device_ref,r.kind,r.item_key,r.marker_digest,r.revision,r.status,r.reason,
			COALESCE(u.username,''),r.reviewed_at,r.exception_until
		FROM unnest($2::bigint[],$3::text[]) AS preview(source_id,device_ref)
		JOIN plume.ai_endpoint_reviews r USING (source_id,device_ref)
		LEFT JOIN plume.users u ON u.id=r.reviewed_by
		WHERE r.workspace_id=$1
	`, ws, sources, refs)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var scope device
		var kind, key, digest string
		var review EndpointAIReview
		if err := rows.Scan(&scope.source, &scope.ref, &kind, &key, &digest, &review.Revision, &review.Status, &review.Reason,
			&review.Owner, &review.ReviewedAt, &review.ExceptionUntil); err != nil {
			return err
		}
		item := items[scope]
		if kind == "tool" {
			for i := range item.Tools {
				if item.Tools[i].ID == key {
					item.Tools[i].Review = &review
					break
				}
			}
		} else {
			for i := range item.Skills {
				skill := &item.Skills[i]
				if endpointSkillKey(skill.Skill) == key {
					if digest != skill.MarkerDigest {
						review.StaleReason = "marker_changed"
					}
					skill.Review = &review
					break
				}
			}
		}
		if review.StaleReason == "" && review.ExceptionUntil != nil && !review.ExceptionUntil.After(out.ReadAt) {
			review.StaleReason = "exception_expired"
		}
	}
	return rows.Err()
}

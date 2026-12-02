package store

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type PublishedAIActivityApplication struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type AIActivityApplicationBinding struct {
	ApplicationID    string    `json:"applicationId"`
	CatalogDigest    string    `json:"catalogDigest"`
	ActivityRevision int64     `json:"activityRevision"`
	Revision         int64     `json:"revision"`
	Current          bool      `json:"current"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type AIActivityApplicationState struct {
	ActivityID       int64                            `json:"activityId"`
	AssetID          int64                            `json:"assetId"`
	ActivityRevision int64                            `json:"activityRevision"`
	CatalogDigest    string                           `json:"catalogDigest"`
	Applications     []PublishedAIActivityApplication `json:"applications"`
	Binding          *AIActivityApplicationBinding    `json:"binding"`
}

type AIActivityApplicationInput struct {
	ApplicationID            string `json:"applicationId"`
	CatalogDigest            string `json:"catalogDigest"`
	ExpectedActivityRevision int64  `json:"expectedActivityRevision"`
	ExpectedRevision         int64  `json:"expectedRevision"`
}

func readAIActivityApplication(ctx context.Context, tx pgx.Tx, ws int64, activity Activity) (AIActivityApplicationState, error) {
	out := AIActivityApplicationState{
		ActivityID: activity.ID, AssetID: activity.AssetID, ActivityRevision: activity.Revision,
		Applications: []PublishedAIActivityApplication{},
	}
	var binding AIActivityApplicationBinding
	err := tx.QueryRow(ctx, `SELECT application_id,catalog_digest,activity_revision,revision,updated_at
		FROM plume.ai_activity_applications WHERE workspace_id=$1 AND activity_id=$2`, ws, activity.ID).
		Scan(&binding.ApplicationID, &binding.CatalogDigest, &binding.ActivityRevision, &binding.Revision, &binding.UpdatedAt)
	if err == nil {
		out.Binding = &binding
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, storeError(err)
	}
	if activity.Kind != "ai" {
		return out, nil
	}
	catalog, digest, err := publishedAISecurityCatalog(ctx, tx, ws)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.CatalogDigest = digest
	for _, application := range catalog.Applications {
		if !application.Enabled {
			continue
		}
		out.Applications = append(out.Applications, PublishedAIActivityApplication{ID: application.ID, Name: application.Name})
		if out.Binding != nil && binding.ApplicationID == application.ID {
			binding.Current = binding.CatalogDigest == digest && binding.ActivityRevision == activity.Revision
		}
	}
	return out, nil
}

func (s *Store) AIActivityApplication(ctx context.Context, ws, actor, activityID int64) (out AIActivityApplicationState, err error) {
	if activityID < 1 {
		return out, ErrInvalid
	}
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := checkRole(ctx, tx, ws, actor, false); err != nil {
			return err
		}
		activity, err := scanActivity(tx.QueryRow(ctx, activitySelect+` WHERE p.workspace_id=$1 AND p.id=$2`, ws, activityID))
		if err != nil {
			return err
		}
		out, err = readAIActivityApplication(ctx, tx, ws, activity)
		return err
	})
	return out, storeError(err)
}

func (s *Store) SaveAIActivityApplication(ctx context.Context, ws, actor, activityID int64, in AIActivityApplicationInput) (out AIActivityApplicationState, err error) {
	clearing := in.ApplicationID == ""
	if activityID < 1 || in.ExpectedActivityRevision < 1 || in.ExpectedRevision < 0 ||
		clearing && in.CatalogDigest != "" || !clearing && (!gatewayRuntimeID.MatchString(in.ApplicationID) || !securityHex(in.CatalogDigest, 64)) {
		return out, ErrInvalid
	}
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := runtimeOwner(ctx, tx, ws, actor); err != nil {
			return err
		}
		// Publication locks this row before replacing the published catalog. Take the
		// reference lock first to give the lookup and audit the same publication boundary.
		if _, err := tx.Exec(ctx, `SELECT id FROM plume.workspaces WHERE id=$1 FOR KEY SHARE`, ws); err != nil {
			return err
		}
		activity, err := scanActivity(tx.QueryRow(ctx, activitySelect+` WHERE p.workspace_id=$1 AND p.id=$2 FOR UPDATE OF p`, ws, activityID))
		if err != nil {
			return err
		}
		if activity.Revision != in.ExpectedActivityRevision {
			return ErrConflict
		}
		if activity.Kind != "ai" && !clearing {
			return ErrInvalid
		}
		out, err = readAIActivityApplication(ctx, tx, ws, activity)
		if err != nil {
			return err
		}
		var previous AIActivityApplicationBinding
		if out.Binding != nil {
			previous = *out.Binding
		}
		if previous.Revision != in.ExpectedRevision {
			return ErrConflict
		}
		if !clearing {
			if out.CatalogDigest != in.CatalogDigest {
				return ErrConflict
			}
			if !slices.ContainsFunc(out.Applications, func(application PublishedAIActivityApplication) bool {
				return application.ID == in.ApplicationID
			}) {
				return ErrInvalid
			}
		}
		if clearing && previous.ApplicationID == "" || !clearing && previous.Current && previous.ApplicationID == in.ApplicationID {
			return nil
		}
		next := AIActivityApplicationBinding{
			ApplicationID: in.ApplicationID, CatalogDigest: in.CatalogDigest,
			ActivityRevision: activity.Revision, Current: !clearing,
		}
		err = tx.QueryRow(ctx, `INSERT INTO plume.ai_activity_applications
			(workspace_id,activity_id,asset_id,application_id,catalog_digest,activity_revision,revision)
			VALUES($1,$2,$3,$4,$5,$6,1)
			ON CONFLICT(workspace_id,activity_id) DO UPDATE SET application_id=EXCLUDED.application_id,
			catalog_digest=EXCLUDED.catalog_digest,activity_revision=EXCLUDED.activity_revision,
			revision=plume.ai_activity_applications.revision+1,updated_at=clock_timestamp()
			RETURNING revision,updated_at`, ws, activity.ID, activity.AssetID, next.ApplicationID, next.CatalogDigest, next.ActivityRevision).
			Scan(&next.Revision, &next.UpdatedAt)
		if err != nil {
			return err
		}
		action := "ai.activity_application_bound"
		if clearing {
			action = "ai.activity_application_cleared"
		}
		if err := identityAudit(ctx, tx, ws, actor, action, strconv.FormatInt(activity.ID, 10), map[string]any{
			"activityId": activity.ID, "assetId": activity.AssetID, "activityRevision": activity.Revision,
			"applicationId": next.ApplicationID, "catalogDigest": next.CatalogDigest, "revision": next.Revision,
			"previousApplicationId": previous.ApplicationID, "previousCatalogDigest": previous.CatalogDigest, "previousActivityRevision": previous.ActivityRevision,
		}); err != nil {
			return err
		}
		out.Binding = &next
		return nil
	})
	return out, storeError(err)
}

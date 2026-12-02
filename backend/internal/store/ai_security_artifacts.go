package store

import (
	"context"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
	"github.com/jackc/pgx/v5"
)

type AIArtifactEvidence struct {
	aisecurity.ArtifactProvenance
	MarkerMatches    int `json:"markerMatches"`
	MarkerMismatches int `json:"markerMismatches"`
}

type AIArtifactInventory struct {
	DraftRevision     int64                `json:"draftRevision"`
	PublishedRevision int64                `json:"publishedRevision"`
	Draft             []AIArtifactEvidence `json:"draft"`
	Published         []AIArtifactEvidence `json:"published"`
	EndpointTruncated bool                 `json:"endpointTruncated"`
}

func (s *Store) AISecurityArtifacts(ctx context.Context, ws, actor int64) (result AIArtifactInventory, err error) {
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := checkRole(ctx, tx, ws, actor, false); err != nil {
			return err
		}
		draft, err := aiConfiguration(ctx, tx, ws, false)
		if err != nil {
			return err
		}
		result.DraftRevision = draft.Revision
		result.PublishedRevision = draft.PublishedRevision
		result.Draft = artifactEvidence(draft.Configuration)
		result.Published = []AIArtifactEvidence{}
		if draft.PublishedRevision == 0 {
			return nil
		}
		published, _, err := publishedAISecurityCatalog(ctx, tx, ws)
		if err != nil {
			return err
		}
		result.Published = artifactEvidence(published)
		return nil
	})
	if err != nil {
		return result, storeError(err)
	}
	bySkill := map[string][]*AIArtifactEvidence{}
	for _, records := range [][]AIArtifactEvidence{result.Draft, result.Published} {
		for i := range records {
			record := &records[i]
			if record.Kind == "skill" {
				bySkill[record.AssetID] = append(bySkill[record.AssetID], record)
			}
		}
	}
	if len(bySkill) == 0 {
		return result, nil
	}
	endpoints, err := s.EndpointAIInventory(ctx, ws, actor)
	if err != nil {
		return result, err
	}
	result.EndpointTruncated = endpoints.HasMore
	for _, endpoint := range endpoints.Items {
		if !endpoint.Fresh || !endpoint.SourceActive {
			continue
		}
		for _, skill := range endpoint.Skills {
			if skill.MarkerDigest == "" {
				continue
			}
			for _, record := range bySkill[skill.Runtime+":"+skill.Name] {
				if skill.MarkerDigest == record.ExpectedDigest {
					record.MarkerMatches++
				} else {
					record.MarkerMismatches++
				}
			}
		}
	}
	return result, nil
}

func artifactEvidence(config aisecurity.Config) []AIArtifactEvidence {
	results := aisecurity.ArtifactProvenanceResults(config)
	out := make([]AIArtifactEvidence, 0, len(results))
	for _, result := range results {
		out = append(out, AIArtifactEvidence{ArtifactProvenance: result})
	}
	return out
}

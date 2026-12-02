package aisecurity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"time"
	"unicode/utf8"
)

type ManagedSkillRequest struct {
	ApplicationID string
	SkillID       string
	Version       string
	CatalogDigest string
	Member        string
}

var ErrManagedSkillDenied = errors.New("managed skill denied: current trust or package evidence did not match")

// ReadManagedSkillCatalog applies the runtime JSON boundary to an exported catalog.
func ReadManagedSkillCatalog(source io.Reader) (Config, error) {
	var catalog Config
	if source == nil || strictJSON(source, &catalog) != nil {
		return Config{}, ErrManagedSkillDenied
	}
	return catalog, nil
}

// ReadManagedSkill reads one regular member from a bounded immutable ZIP
// snapshot. The managed caller supplies the application and a loader for the
// currently trusted, published catalog. Use the returned bytes directly instead
// of opening the original source again after the check.
func ReadManagedSkill(ctx context.Context, catalog func(context.Context) (Config, error), request ManagedSkillRequest, source io.Reader) ([]byte, error) {
	if request.Member == "" {
		request.Member = skillMarker
	}
	if ctx.Err() != nil || catalog == nil || !validID(request.ApplicationID) || !artifactSkillID(request.SkillID) ||
		!validID(request.Version) || !digest.MatchString(request.CatalogDigest) || !artifactFileName(request.Member) {
		return nil, ErrManagedSkillDenied
	}
	statement, ok := currentManagedSkill(ctx, catalog, request)
	if !ok {
		return nil, ErrManagedSkillDenied
	}
	raw, err := readArtifactArchive(source)
	if err != nil || artifactDataSHA256(raw) != statement.SkillPackage.ArchiveSHA256 {
		return nil, ErrManagedSkillDenied
	}
	artifact, contents, err := inspectArtifactArchive(raw, request.Member)
	marker := contents[skillMarker]
	data, present := contents[request.Member]
	if err != nil || artifact.ManifestSHA256 != statement.SkillPackage.ManifestSHA256 || !present ||
		len(bytes.TrimSpace(marker)) == 0 || !utf8.Valid(marker) || artifactDataSHA256(marker) != statement.Digest {
		return nil, ErrManagedSkillDenied
	}
	if _, ok := currentManagedSkill(ctx, catalog, request); !ok {
		return nil, ErrManagedSkillDenied
	}
	return data, nil
}

func currentManagedSkill(ctx context.Context, catalog func(context.Context) (Config, error), request ManagedSkillRequest) (ArtifactStatement, bool) {
	if ctx.Err() != nil {
		return ArtifactStatement{}, false
	}
	cfg, err := catalog(ctx)
	if err != nil || ctx.Err() != nil || ValidateConfig(cfg) != nil || ConfigDigest(cfg) != request.CatalogDigest {
		return ArtifactStatement{}, false
	}
	policy := cfg.Policy.ArtifactProvenance
	if policy == nil || !slices.Contains(policy.SkillApplications[request.SkillID], request.ApplicationID) ||
		!slices.ContainsFunc(cfg.Applications, func(app Application) bool { return app.ID == request.ApplicationID && app.Enabled }) {
		return ArtifactStatement{}, false
	}
	for _, statement := range policy.Statements {
		if statement.Kind != "skill" || statement.AssetID != request.SkillID || statement.Version != request.Version ||
			statement.SkillPackage == nil || !time.Now().Before(statement.SkillPackage.ExpiresAt) {
			continue
		}
		for _, publisher := range policy.Publishers {
			if publisher.ID == statement.PublisherID && verifyArtifactStatement(artifactPublicKey(publisher.PublicKey), statement) {
				return statement, true
			}
		}
	}
	return ArtifactStatement{}, false
}

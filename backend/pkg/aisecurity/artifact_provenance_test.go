package aisecurity

import (
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func TestArtifactProvenanceRequiresIndependentPublisherPin(t *testing.T) {
	pub, prv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := fixture()
	cfg.Models[0].IntegrityDigest = strings.Repeat("a", 64)
	cfg.Models[0].Version = "v1"
	cfg.Models[0].SourceRef = "private-registry/model"
	model := ArtifactStatement{Kind: "model", AssetID: "enterprise", PublisherID: "approved",
		Version: "v1", SourceRef: cfg.Models[0].SourceRef, Digest: cfg.Models[0].IntegrityDigest}
	skill := ArtifactStatement{Kind: "skill", AssetID: "codex:approved-skill", PublisherID: "approved",
		Version: "v1", SourceRef: "workspace-ledger/skill", Digest: strings.Repeat("b", 64)}
	model.Signature = hex.EncodeToString(ed25519.Sign(prv, ArtifactSignatureMessage(model)))
	skill.Signature = hex.EncodeToString(ed25519.Sign(prv, ArtifactSignatureMessage(skill)))
	policy := &ArtifactProvenancePolicy{
		Publishers:        []ArtifactPublisher{{ID: "approved", PublicKey: hex.EncodeToString(pub)}},
		Statements:        []ArtifactStatement{model, skill},
		SkillApplications: map[string][]string{"codex:approved-skill": {"app"}},
	}
	cfg.Policy.ArtifactProvenance = policy
	if err := ValidateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	check := ArtifactProvenanceResults(cfg)
	if check[0].Signature != "verified" || check[0].CatalogMatch != "matches" || !slices.Equal(check[0].ApplicationIDs, []string{"app"}) ||
		check[1].Signature != "verified" || check[1].CatalogMatch != "endpoint_observation_required" || !slices.Equal(check[1].ApplicationIDs, []string{"app"}) {
		t.Fatalf("verification lost signature or dependent application: %+v", check)
	}
	cfg.Models[0].Version = "drifted-version"
	if check := ArtifactProvenanceResults(cfg)[0]; check.CatalogMatch != "mismatch" || check.Signature != "verified" {
		t.Fatal("catalog drift was confused with a signature failure")
	}
	policy.Statements[0].Digest = strings.Repeat("c", 64)
	if ArtifactProvenanceResults(cfg)[0].Signature != "invalid" {
		t.Fatal("tampered metadata was accepted")
	}
	policy.Publishers[0].PublicKey = "01" + strings.Repeat("00", 31)
	if ValidateConfig(cfg) == nil || ArtifactProvenanceResults(cfg)[1].Signature != "invalid" {
		t.Fatal("identity point was accepted as a publisher key")
	}
	policy.Publishers = nil
	if ValidateConfig(cfg) == nil {
		t.Fatal("catalog accepted a signature without a configured key")
	}
}

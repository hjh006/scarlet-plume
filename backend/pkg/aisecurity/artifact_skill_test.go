package aisecurity

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

const fixtureSkillMarker = "---\nname: sample-skill\n---\nSample content\n"

func fixtureSkillZIP(t *testing.T, names ...string) []byte {
	t.Helper()
	var output bytes.Buffer
	archive := zip.NewWriter(&output)
	for _, name := range names {
		file, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "/") {
			continue
		}
		text := "sample reference\n"
		if name == skillMarker {
			text = fixtureSkillMarker
		}
		if _, err := io.WriteString(file, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestManagedSkillAdmissionUsesCurrentPublishedTrust(t *testing.T) {
	raw := fixtureSkillZIP(t, "references/guide.txt", skillMarker)
	pack, err := InspectArtifactPackage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Files) != 2 || pack.Files[0].Path != skillMarker || pack.Files[0].SHA256 != artifactDataSHA256([]byte(fixtureSkillMarker)) {
		t.Fatalf("invalid package manifest: %+v", pack)
	}
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, member string
		want         string
	}{
		{name: "skill marker", want: fixtureSkillMarker},
		{name: "exact regular member", member: "references/guide.txt", want: "sample reference\n"},
		{name: "missing member", member: "references/missing.txt"},
		{name: "wrong version"},
		{name: "expired signed trust"},
		{name: "changed ZIP"},
		{name: "signed manifest mismatch"},
		{name: "invalid signature"},
		{name: "disabled application"},
		{name: "stale initial catalog"},
		{name: "trust revoked after scan"},
		{name: "trust source lost after scan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixture()
			statement := ArtifactStatement{Kind: "skill", AssetID: "codex:sample-skill", PublisherID: "publisher",
				Version: "v1", SourceRef: "customer/approved-release", Digest: pack.Files[0].SHA256,
				SkillPackage: &SignedSkillPackage{ArchiveSHA256: pack.PackageSHA256, ManifestSHA256: pack.ManifestSHA256, ExpiresAt: time.Now().Add(time.Minute).UTC()}}
			if tc.name == "expired signed trust" {
				statement.SkillPackage.ExpiresAt = time.Now().Add(-time.Minute)
			}
			if tc.name == "signed manifest mismatch" {
				statement.SkillPackage.ManifestSHA256 = pack.PackageSHA256
			}
			statement.Signature = hex.EncodeToString(ed25519.Sign(private, ArtifactSignatureMessage(statement)))
			if tc.name == "invalid signature" {
				statement.SourceRef = "customer/changed-source"
			}
			cfg.Policy.ArtifactProvenance = &ArtifactProvenancePolicy{
				Publishers: []ArtifactPublisher{{ID: statement.PublisherID, PublicKey: hex.EncodeToString(pub)}},
				Statements: []ArtifactStatement{statement}, SkillApplications: map[string][]string{statement.AssetID: {"app"}},
			}
			if tc.name == "disabled application" {
				cfg.Applications[0].Enabled = false
			}
			request := ManagedSkillRequest{"app", statement.AssetID, statement.Version, ConfigDigest(cfg), tc.member}
			if tc.name == "wrong version" {
				request.Version = "v2"
			}
			if tc.name == "stale initial catalog" {
				request.CatalogDigest = pack.PackageSHA256
			}
			source := raw
			if tc.name == "changed ZIP" {
				source = fixtureSkillZIP(t, skillMarker, "references/changed.txt")
			}
			loads := 0
			content, err := ReadManagedSkill(t.Context(), func(context.Context) (Config, error) {
				loads++
				if loads == 2 && tc.name == "trust source lost after scan" {
					return Config{}, errors.New("source offline")
				}
				current := cfg
				if loads == 2 && tc.name == "trust revoked after scan" {
					current.Policy.ArtifactProvenance = nil
				}
				return current, nil
			}, request, bytes.NewReader(source))
			if tc.want != "" {
				if err != nil || string(content) != tc.want || loads != 2 {
					t.Fatalf("expected admitted verified bytes after two trust loads: err=%v loads=%d", err, loads)
				}
			} else if !errors.Is(err, ErrManagedSkillDenied) || content != nil {
				t.Fatalf("deny released content or returned the wrong error: %v", err)
			}
		})
	}
}

func TestArtifactPackageRejectsAmbiguousFileTrees(t *testing.T) {
	for _, entries := range [][]string{{skillMarker, "skill.md"}, {skillMarker, "notes", "notes/guide.txt"},
		{skillMarker, "Notes/a.txt", "notes/b.txt"}, {skillMarker, "notes/"}} {
		pack, err := InspectArtifactPackage(bytes.NewReader(fixtureSkillZIP(t, entries...)))
		if len(entries) == 2 && entries[1] == "notes/" {
			if err != nil || len(pack.Files) != 1 {
				t.Fatalf("empty regular directory should not alter file manifest: %+v %v", pack, err)
			}
		} else if err == nil {
			t.Fatalf("ambiguous ZIP names were accepted: %v", entries)
		}
	}
}

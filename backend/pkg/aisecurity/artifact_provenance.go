package aisecurity

import (
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strings"
	"time"
	"unicode"

	"filippo.io/edwards25519"
)

// ArtifactProvenancePolicy records workspace-selected publisher keys separately
// from the signed statements. Keys are never adopted from statements.
type ArtifactProvenancePolicy struct {
	Publishers         []ArtifactPublisher `json:"publishers"`
	Statements         []ArtifactStatement `json:"statements"`
	SkillApplications  map[string][]string `json:"skillApplications,omitempty"`
	RequiredMCPToolIDs []string            `json:"requiredMcpToolIds,omitempty"`
}

type ArtifactPublisher struct {
	ID        string `json:"id"`
	PublicKey string `json:"publicKey"`
}

type ArtifactStatement struct {
	Kind                 string              `json:"kind"`
	AssetID              string              `json:"assetId"`
	PublisherID          string              `json:"publisherId"`
	Version              string              `json:"version"`
	SourceRef            string              `json:"sourceRef"`
	Digest               string              `json:"digest"`
	Signature            string              `json:"signature"`
	MCPDefinitionsDigest string              `json:"mcpDefinitionsDigest,omitempty"`
	SkillPackage         *SignedSkillPackage `json:"skillPackage,omitempty"`
}

type SignedSkillPackage struct {
	ArchiveSHA256  string    `json:"archiveSha256"`
	ManifestSHA256 string    `json:"manifestSha256"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

type ArtifactProvenance struct {
	Kind           string   `json:"kind"`
	AssetID        string   `json:"assetId"`
	PublisherID    string   `json:"publisherId"`
	Version        string   `json:"version"`
	SourceRef      string   `json:"sourceRef"`
	ExpectedDigest string   `json:"expectedDigest"`
	Signature      string   `json:"signature"`
	CatalogMatch   string   `json:"catalogMatch"`
	ApplicationIDs []string `json:"applicationIds"`
}

func artifactSkillID(id string) bool {
	runtime, name, found := strings.Cut(id, ":")
	return found && len(name) <= 64 && name != "" && slices.Contains([]string{"agents", "claude", "codex", "cursor", "gemini", "opencode"}, runtime) &&
		!strings.HasPrefix(name, "-") && !strings.HasSuffix(name, "-") && !strings.Contains(name, "--") &&
		!strings.ContainsFunc(name, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') })
}

func validArtifactText(value string, limit int) bool {
	return value != "" && bounded(value, limit) && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

func artifactPublicKey(encoded string) ed25519.PublicKey {
	if !digest.MatchString(encoded) {
		return nil
	}
	raw, _ := hex.DecodeString(encoded)
	point, err := new(edwards25519.Point).SetBytes(raw)
	if err != nil || !slices.Equal(raw, point.Bytes()) ||
		new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil
	}
	return ed25519.PublicKey(raw)
}

func validArtifactProvenance(policy *ArtifactProvenancePolicy, apps, models, tools map[string]bool, catalogTools []Tool) bool {
	if policy == nil {
		return true
	}
	if len(policy.Publishers) > 32 || len(policy.Statements) > 256 || len(policy.SkillApplications) > 256 {
		return false
	}
	if !list(policy.RequiredMCPToolIDs, 256, func(id string) bool {
		return slices.ContainsFunc(catalogTools, func(tool Tool) bool {
			return tool.ID == id && tool.Protocol == "mcp_http"
		})
	}) {
		return false
	}
	keys := map[string]bool{}
	for _, publisher := range policy.Publishers {
		if !addID(keys, publisher.ID) || artifactPublicKey(publisher.PublicKey) == nil {
			return false
		}
	}
	seen := map[string]bool{}
	for _, statement := range policy.Statements {
		ref := statement.Kind + "/" + statement.AssetID
		if seen[ref] || !keys[statement.PublisherID] || !digest.MatchString(statement.Digest) ||
			!validArtifactText(statement.Version, 80) || !validArtifactText(statement.SourceRef, 240) ||
			len(statement.Signature) != ed25519.SignatureSize*2 || statement.Signature != strings.ToLower(statement.Signature) {
			return false
		}
		if _, err := hex.DecodeString(statement.Signature); err != nil {
			return false
		}
		if statement.MCPDefinitionsDigest != "" && (statement.Kind != "tool" || !digest.MatchString(statement.MCPDefinitionsDigest)) {
			return false
		}
		if pack := statement.SkillPackage; pack != nil && (statement.Kind != "skill" || !validID(statement.Version) ||
			!digest.MatchString(pack.ArchiveSHA256) || !digest.MatchString(pack.ManifestSHA256) || pack.ExpiresAt.IsZero()) {
			return false
		}
		switch statement.Kind {
		case "model":
			if !models[statement.AssetID] {
				return false
			}
		case "tool":
			if !tools[statement.AssetID] {
				return false
			}
		case "skill":
			if !artifactSkillID(statement.AssetID) {
				return false
			}
		default:
			return false
		}
		seen[ref] = true
	}
	for id, appIDs := range policy.SkillApplications {
		if !seen["skill/"+id] || !list(appIDs, 64, validID) || !references(appIDs, apps) {
			return false
		}
	}
	return true
}

// ArtifactSignatureMessage is UTF-8, with LF separators and no trailing LF.
func ArtifactSignatureMessage(statement ArtifactStatement) []byte {
	lines := []string{"scarlet-artifact-v1", statement.Kind, statement.AssetID, statement.PublisherID,
		statement.Version, statement.SourceRef, statement.Digest}
	if statement.MCPDefinitionsDigest != "" {
		lines[0] = "scarlet-artifact-v2"
		lines = append(lines, statement.MCPDefinitionsDigest)
	}
	if pack := statement.SkillPackage; pack != nil {
		lines[0] = "scarlet-skill-package-v1"
		lines = append(lines, pack.ArchiveSHA256, pack.ManifestSHA256, pack.ExpiresAt.UTC().Format(time.RFC3339Nano))
	}
	return []byte(strings.Join(lines, "\n"))
}

func verifyArtifactStatement(key ed25519.PublicKey, s ArtifactStatement) bool {
	signature, _ := hex.DecodeString(s.Signature)
	return key != nil && ed25519.Verify(key, ArtifactSignatureMessage(s), signature)
}

// MCPDefinitionsDigest binds every defined action to its canonical provider
// definition. A candidate with any unpinned action cannot obtain a digest.
func MCPDefinitionsDigest(tool Tool) string {
	if tool.Protocol != "mcp_http" || len(tool.Actions) == 0 || len(tool.DefinitionDigests) != len(tool.Actions) {
		return ""
	}
	for _, action := range tool.Actions {
		if !digest.MatchString(tool.DefinitionDigests[action]) {
			return ""
		}
	}
	return hash(struct {
		Protocol string            `json:"protocol"`
		Actions  map[string]string `json:"actions"`
	}{MCPVersion, tool.DefinitionDigests})
}

// requiredMCPArtifact checks whether this tool opts in and whether the current
// catalog has a matching declaration. A missing declaration keeps the tool
// denied, which lets an administrator revoke it without removing enforcement.
func requiredMCPArtifact(policy *ArtifactProvenancePolicy, tool Tool) (ArtifactStatement, bool) {
	if policy == nil || !slices.Contains(policy.RequiredMCPToolIDs, tool.ID) {
		return ArtifactStatement{}, false
	}
	definitions := MCPDefinitionsDigest(tool)
	if definitions == "" || !validID(tool.Version) {
		return ArtifactStatement{}, true
	}
	for _, statement := range policy.Statements {
		if statement.Kind != "tool" || statement.AssetID != tool.ID || statement.Version != tool.Version ||
			statement.SourceRef != tool.SourceRef || statement.Digest != tool.IntegrityDigest ||
			statement.MCPDefinitionsDigest != definitions {
			continue
		}
		for _, publisher := range policy.Publishers {
			if publisher.ID == statement.PublisherID && verifyArtifactStatement(artifactPublicKey(publisher.PublicKey), statement) {
				return statement, true
			}
		}
	}
	return ArtifactStatement{}, true
}

func ArtifactProvenanceResults(config Config) []ArtifactProvenance {
	out := []ArtifactProvenance{}
	policy := config.Policy.ArtifactProvenance
	if policy == nil {
		return out
	}
	keys := make(map[string]ed25519.PublicKey, len(policy.Publishers))
	for _, publisher := range policy.Publishers {
		keys[publisher.ID] = artifactPublicKey(publisher.PublicKey)
	}
	type pin struct{ digest, version, source, definitions string }
	modelPins := make(map[string]pin, len(config.Models))
	toolPins := make(map[string]pin, len(config.Tools))
	for _, model := range config.Models {
		modelPins[model.ID] = pin{digest: model.IntegrityDigest, version: model.Version, source: model.SourceRef}
	}
	for _, tool := range config.Tools {
		toolPins[tool.ID] = pin{tool.IntegrityDigest, tool.Version, tool.SourceRef, MCPDefinitionsDigest(tool)}
	}
	for _, statement := range policy.Statements {
		result := ArtifactProvenance{
			Kind: statement.Kind, AssetID: statement.AssetID, PublisherID: statement.PublisherID, Version: statement.Version,
			SourceRef: statement.SourceRef, ExpectedDigest: statement.Digest, Signature: "invalid", CatalogMatch: "not_pinned",
			ApplicationIDs: []string{},
		}
		key := keys[statement.PublisherID]
		if verifyArtifactStatement(key, statement) {
			result.Signature = "verified"
		}
		if statement.Kind == "skill" {
			result.CatalogMatch = "endpoint_observation_required"
			result.ApplicationIDs = append(result.ApplicationIDs, policy.SkillApplications[statement.AssetID]...)
		} else {
			p := modelPins[statement.AssetID]
			if statement.Kind == "tool" {
				p = toolPins[statement.AssetID]
			}
			if (p.digest != "" && p.digest != statement.Digest) ||
				(p.version != "" && p.version != statement.Version) ||
				(p.source != "" && p.source != statement.SourceRef) ||
				(statement.MCPDefinitionsDigest != "" && p.definitions != statement.MCPDefinitionsDigest) {
				result.CatalogMatch = "mismatch"
			} else if p.digest != "" && p.version != "" && p.source != "" {
				result.CatalogMatch = "matches"
			}
			for _, app := range config.Applications {
				dependencies := app.ModelIDs
				if statement.Kind == "tool" {
					dependencies = app.ToolIDs
				}
				if slices.Contains(dependencies, statement.AssetID) {
					result.ApplicationIDs = append(result.ApplicationIDs, app.ID)
				}
			}
		}
		slices.Sort(result.ApplicationIDs)
		out = append(out, result)
	}
	return out
}

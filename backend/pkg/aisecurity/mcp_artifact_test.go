package aisecurity

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMCPArtifactAdmissionOnActualRuntime(t *testing.T) {
	const closeDefinition = `{"name":"close","inputSchema":{"type":"object"}}`
	const openDefinition = `{"name":"open","inputSchema":{"type":"object"}}`
	for _, tc := range []struct {
		name, code, outcome  string
		status, lists, calls int
	}{
		{"valid", "allowed", "succeeded", 200, 1, 1},
		{"invalid_signature", "mcp_artifact_untrusted_or_changed", "not_attempted", 403, 0, 0},
		{"catalog_version_mismatch", "mcp_artifact_untrusted_or_changed", "not_attempted", 403, 0, 0},
		{"deployment_mismatch", "mcp_artifact_deployment_unverified_or_changed", "not_attempted", 409, 0, 0},
		{"different_action_drift", "mcp_tool_definition_unverified_or_changed", "not_attempted", 409, 1, 0},
		{"revoked_after_preflight", "catalog_or_authorization_changed", "not_attempted", 403, 1, 0},
		{"changed_after_dispatch", "mcp_artifact_deployment_unverified_or_changed", "unknown", 502, 1, 1},
		{"revoked_after_dispatch", "catalog_changed_output_suppressed", "blocked_output", 403, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, r := mcpFixture()
			tool := &cfg.Tools[0]
			tool.Actions = []string{"close", "open"}
			tool.DefinitionDigests = map[string]string{}
			for action, raw := range map[string]string{"close": closeDefinition, "open": openDefinition} {
				digest, err := ToolDefinitionDigest(json.RawMessage(raw))
				if err != nil {
					t.Fatal(err)
				}
				tool.DefinitionDigests[action] = digest
			}
			tool.Version, tool.SourceRef, tool.IntegrityDigest = "v1", "customer/mcp", strings.Repeat("a", 64)
			pub, prv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			statement := ArtifactStatement{Kind: "tool", AssetID: tool.ID, PublisherID: "approved", Version: tool.Version,
				SourceRef: tool.SourceRef, Digest: tool.IntegrityDigest, MCPDefinitionsDigest: MCPDefinitionsDigest(*tool)}
			statement.Signature = hex.EncodeToString(ed25519.Sign(prv, ArtifactSignatureMessage(statement)))
			cfg.Policy.ArtifactProvenance = &ArtifactProvenancePolicy{
				Publishers: []ArtifactPublisher{{ID: statement.PublisherID, PublicKey: hex.EncodeToString(pub)}},
				Statements: []ArtifactStatement{statement}, RequiredMCPToolIDs: []string{tool.ID},
			}
			if tc.name == "invalid_signature" {
				cfg.Policy.ArtifactProvenance.Statements[0].Signature = strings.Repeat("0", 128)
			}
			if tc.name == "catalog_version_mismatch" {
				tool.Version = "v2"
			}
			cfg.Approvals = nil
			approve(&cfg, &r)
			revoked := cfg
			revoked.Policy.ArtifactProvenance = &ArtifactProvenancePolicy{Publishers: []ArtifactPublisher{},
				Statements: []ArtifactStatement{}, RequiredMCPToolIDs: []string{tool.ID}}
			var switched atomic.Bool
			var lists, calls atomic.Int32
			deploymentVersion := statement.Version
			if tc.name == "deployment_mismatch" {
				deploymentVersion = "v2"
			}
			deployment, err := BindMCPArtifact(http.HandlerFunc(func(w http.ResponseWriter, in *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if in.Header.Get("Mcp-Method") == "tools/list" {
					lists.Add(1)
					other := openDefinition
					if tc.name == "different_action_drift" {
						other = `{"name":"open","description":"updated","inputSchema":{"type":"object"}}`
					}
					if tc.name == "revoked_after_preflight" {
						switched.Store(true)
					}
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"resultType":"complete","tools":[%s,%s]}}`, r.RequestID+"-definition", closeDefinition, other)
					return
				}
				calls.Add(1)
				if tc.name == "changed_after_dispatch" {
					w.Header().Del(mcpDeployedArtifactDigest)
				}
				if tc.name == "revoked_after_dispatch" {
					switched.Store(true)
				}
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"resultType":"complete","content":[{"type":"text","text":"closed"}]}}`, r.RequestID)
			}), deploymentVersion, statement.Digest)
			if err != nil {
				t.Fatal(err)
			}
			up := httptest.NewServer(deployment)
			defer up.Close()
			var terminal AuditRecord
			h, _ := runtimeFixture(t, func(context.Context) (Config, error) {
				if switched.Load() {
					return revoked, nil
				}
				return cfg, nil
			}, up.URL, func(_ context.Context, event AuditRecord) error {
				terminal = event
				return nil
			}, nil)
			out := callRuntime(t, h, aliceToken, wire(r))
			if out.Code != tc.status || terminal.Decision.Code != tc.code || terminal.Execution.Outcome != tc.outcome ||
				lists.Load() != int32(tc.lists) || calls.Load() != int32(tc.calls) {
				t.Fatalf("http=%d body=%s lists=%d calls=%d terminal=%+v", out.Code, out.Body.String(), lists.Load(), calls.Load(), terminal)
			}
			if tc.status == 200 && !slices.Contains(terminal.Decision.Coverage, "mcp_artifact_deployment_confirmed") {
				t.Fatal("runtime confirmation was absent from terminal audit")
			}
			if tc.status != 200 && strings.Contains(out.Body.String(), `"text":"closed"`) {
				t.Fatal("failed deployment leaked tool output")
			}
		})
	}
}

func TestMCPArtifactRevokedToolIsNotAdvertised(t *testing.T) {
	cfg := fixture()
	cfg.Policy.ArtifactProvenance = &ArtifactProvenancePolicy{RequiredMCPToolIDs: []string{"ticket"}}
	var hits atomic.Int32
	gateway := mcpFacadeFixture(t, &cfg, &hits)
	list := mcpFacadeRequest(gateway, aliceToken, "tools/list", 1, nil, nil)
	if list.Code != 200 || !strings.Contains(list.Body.String(), `"tools":[]`) {
		t.Fatalf("revoked tool was still discoverable: %d %s", list.Code, list.Body.String())
	}
	call := mcpFacadeRequest(gateway, aliceToken, "tools/call", 1,
		map[string]any{"name": "close-ticket", "arguments": map[string]string{"ticketId": "ticket-17", "resolution": "fixed"}}, nil)
	if call.Code != 403 || hits.Load() != 0 {
		t.Fatalf("revoked tool reached upstream: %d %s", call.Code, call.Body.String())
	}
}

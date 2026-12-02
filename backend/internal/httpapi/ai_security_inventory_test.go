package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestAISecurityInventoryHTTP(t *testing.T) {
	ctx := t.Context()
	f := newIdentityHTTPFixture(t)
	other := newIdentityHTTPFixture(t)
	base := "/api/v1/workspaces/" + f.ws.Slug + "/ai-security/inventory"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func() (store.AISecurityInventory, string) {
		t.Helper()
		response := identityHTTPRequest(t, f.handler, "GET", base, "", f.viewerCookie, "", http.StatusOK)
		var out store.AISecurityInventory
		must(json.Unmarshal(response.Body.Bytes(), &out))
		return out, response.Body.String()
	}

	identityHTTPRequest(t, f.handler, "GET", base, "", nil, "", http.StatusUnauthorized)
	identityHTTPRequest(t, f.handler, "GET", base, "", other.cookie, "", http.StatusNotFound)
	empty, _ := read()
	if empty.DraftRevision != 0 || empty.PublishedRevision != 0 || empty.PublishedDigest != "" ||
		empty.Coverage != (store.AIPublishedCoverage{WindowDays: 7}) ||
		empty.Applications == nil || empty.Models == nil || empty.Tools == nil ||
		len(empty.Applications)+len(empty.Models)+len(empty.Tools) != 0 {
		t.Fatalf("empty inventory fabricated or omitted records: %+v", empty)
	}

	published := aisecurity.DefaultConfig()
	published.Applications = []aisecurity.Application{
		{ID: "support", Name: "Published support", Enabled: true, Version: "v2", ModelIDs: []string{"model"},
			ToolIDs: []string{"mcp", "plain"}, DocumentIDs: []string{"private-document-id"}, PrincipalIDs: []string{"private-principal-id"}},
		{ID: "waiting", Name: "No observations", Enabled: true},
	}
	published.Models = []aisecurity.Model{
		{ID: "model", Name: "Model", Enabled: true, Provider: "Provider", Region: "local",
			EndpointRef: "private-model-reference", UpstreamModel: "private-upstream-model"},
	}
	published.Tools = []aisecurity.Tool{
		{ID: "mcp", Name: "MCP", Enabled: true, Protocol: "mcp_http", HighImpact: true, Actions: []string{"read"},
			EndpointRef: "private-mcp-reference", Targets: []string{"private-tool-target"}, TargetArgument: "target",
			DefinitionDigests: map[string]string{"read": strings.Repeat("b", 64)}},
		{ID: "plain", Name: "JSON", Enabled: true},
	}
	published.Principals = []aisecurity.Principal{{ID: "private-principal-id", Name: "Private principal name"}}
	published.Documents = []aisecurity.Document{{ID: "private-document-id", Name: "Private document name", SourceRef: "private-source-ref"}}

	publish := func(f identityHTTPFixture, config aisecurity.Config, revision int64) string {
		t.Helper()
		raw, err := json.Marshal(config)
		must(err)
		digest := aisecurity.ConfigDigest(config)
		_, err = f.pool.Exec(ctx, `
			INSERT INTO plume.ai_security_configurations(workspace_id,revision,configuration,updated_by,
				published_revision,published_configuration,published_digest,published_by,published_at)
			VALUES($1,$2,$3,$4,$2,$3,$5,$4,now())
			ON CONFLICT (workspace_id) DO UPDATE SET revision=$2,configuration=$3,published_revision=$2,
				published_configuration=$3,published_digest=$5,published_at=now()`, f.ws.ID, revision, raw, f.owner.ID, digest)
		must(err)
		return digest
	}
	issue := func(f identityHTTPFixture, app, digest, name string) (store.AISecurityRuntimeSource, string) {
		t.Helper()
		token := fmt.Sprintf("%x", sha256.Sum256([]byte(f.ws.Slug+":"+name)))
		source, err := f.repo.CreateAISecurityRuntimeSource(ctx, f.ws.ID, f.owner.ID, store.AISecurityRuntimeSourceInput{
			Name: name, ApplicationID: app, CatalogDigest: digest,
		}, token)
		must(err)
		return source, token
	}
	observe := func(f identityHTTPFixture, app, digest, token, stage string, execution aisecurity.Execution) {
		t.Helper()
		event := aisecurity.AuditRecord{
			EventID: strings.Repeat("a", 32), RequestID: "inventory-fixture", Stage: stage, ObservedAt: time.Now().UTC(),
			Decision: aisecurity.Decision{Outcome: "allow", Code: "allowed", CatalogVersion: published.Version,
				CatalogDigest: digest, RequestDigest: strings.Repeat("c", 64), Kind: "model", ApplicationID: app,
				PrincipalID: "private-principal-id"},
			Execution: execution,
		}
		if execution.Outcome == "blocked_output" {
			event.Decision.Outcome = "deny"
			event.Decision.Code = "output_policy_denied"
		}
		first, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, event)
		must(err)
		replay, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, event)
		must(err)
		if first.Replayed || !replay.Replayed || first.ID != replay.ID {
			t.Fatal("invalid receipt replay fixture")
		}
	}

	asset, err := f.repo.CreateAsset(ctx, f.ws.ID, "Synthetic support data", "Inventory", "QA")
	must(err)
	bind := func(name, digest string) store.Activity {
		t.Helper()
		activity, err := f.repo.CreateActivity(ctx, f.ws.ID, f.owner.ID, store.ActivityInput{
			AssetID: asset.ID, Name: name, Kind: "ai", Purpose: "Inventory binding coverage",
		})
		must(err)
		_, err = f.repo.SaveAIActivityApplication(ctx, f.ws.ID, f.owner.ID, activity.ID, store.AIActivityApplicationInput{
			ApplicationID: "support", CatalogDigest: digest, ExpectedActivityRevision: activity.Revision,
		})
		must(err)
		return activity
	}

	previous := published
	previous.Policy.Version = "prior-policy"
	oldDigest := publish(f, previous, 1)
	_, historical := issue(f, "support", oldDigest, "private-historical-source")
	success := aisecurity.Execution{Attempted: true, Outcome: "succeeded", HTTPStatus: 200}
	observe(f, "support", oldDigest, historical, "completed", success)
	bind("Historical activity", oldDigest)
	digest := publish(f, published, 2)
	currentSource, current := issue(f, "support", digest, "private-current-source")
	observe(f, "support", digest, current, "completed", success)
	must(f.repo.RevokeAISecurityRuntimeSource(ctx, f.ws.ID, f.owner.ID, currentSource.ID))
	idleSource, idleToken := issue(f, "waiting", digest, "private-idle-source")

	latestID := int64(0)
	for i := range 6 {
		latestID = bind(fmt.Sprintf("Current activity %d", i), digest).ID
	}
	stale := bind("Stale activity", digest)
	updated := stale.ActivityInput
	updated.Name = "Changed activity revision"
	_, err = f.repo.UpdateActivity(ctx, f.ws.ID, f.owner.ID, stale.ID, store.ActivityUpdateInput{ActivityInput: updated, Revision: stale.Revision})
	must(err)

	publish(other, published, 2)
	_, foreign := issue(other, "support", digest, "other-workspace-source")
	observe(other, "support", digest, foreign, "completed", success)

	draft := published
	draft.Applications = []aisecurity.Application{
		{ID: "candidate", Name: "Local candidate", Enabled: true},
		{ID: "support", Name: "Renamed draft", Enabled: false, Version: "v3", ModelIDs: []string{"draft-model"}},
	}
	draft.Models = []aisecurity.Model{{ID: "draft-model", Name: "Draft model"}}
	draft.Tools = []aisecurity.Tool{{ID: "mcp", Name: "Draft MCP", Protocol: "mcp_http", Actions: []string{"read"}}}
	raw, err := json.Marshal(draft)
	must(err)
	_, err = f.pool.Exec(ctx, "UPDATE plume.ai_security_configurations SET revision=3,configuration=$2 WHERE workspace_id=$1", f.ws.ID, raw)
	must(err)

	out, body := read()
	if out.PublishedDigest != digest || out.PublishedRevision != 2 || out.DraftRevision != 3 || len(out.Applications) != 3 {
		t.Fatalf("unexpected inventory revisions or application count: %+v", out)
	}
	candidate, support, waiting := out.Applications[0], out.Applications[1], out.Applications[2]
	if candidate.ID != "candidate" || candidate.Draft == nil || candidate.Published != nil || candidate.ActivityCount != 0 {
		t.Fatalf("candidate was not draft-only: %+v", candidate)
	}
	if waiting.ID != "waiting" || waiting.Draft != nil || waiting.Published == nil || waiting.Receipts != (store.AIInventoryReceiptSummary{}) {
		t.Fatalf("configured but silent source was treated as observed: %+v", waiting)
	}
	if out.Coverage != (store.AIPublishedCoverage{WindowDays: 7, PublishedApps: 2, AuthorizedApps: 1}) ||
		candidate.Coverage != nil || waiting.Coverage == nil || waiting.Coverage.AuthorizedSources != 1 ||
		waiting.Coverage.LastReportAt != nil || support.Coverage == nil || support.Coverage.AuthorizedSources != 0 || support.Coverage.LastReportAt != nil {
		t.Fatalf("draft, revoked and foreign source records distorted current coverage: %+v, apps %+v", out.Coverage, out.Applications)
	}
	if support.ID != "support" || support.Name != "Published support" || support.Draft == nil || support.Draft.Enabled ||
		support.Draft.Version != "v3" || support.Published == nil || !support.Published.Enabled || support.Published.Version != "v2" ||
		support.Published.DocumentCount != 1 || support.Published.PrincipalCount != 1 ||
		len(support.Draft.ModelIDs) != 1 || support.Draft.ModelIDs[0] != "draft-model" ||
		len(support.Published.ToolIDs) != 2 {
		t.Fatalf("draft overwritten published state: %+v", support)
	}
	if support.Receipts.CurrentCount != 1 || support.Receipts.HistoricalCount != 1 ||
		support.Receipts.LastCurrentAt == nil || support.Receipts.LastHistoricalAt == nil {
		t.Fatalf("receipts lost exact workspace/digest/replay isolation: %+v", support.Receipts)
	}
	if support.ActivityCount != 6 || len(support.Activities) != 5 || support.Activities[0].ID != latestID ||
		support.Activities[0].AssetID != asset.ID || support.Activities[0].AssetOwnerTeam != "QA" {
		t.Fatalf("activity projection included stale, historical or excess bindings: %+v", support.Activities)
	}
	if len(out.Models) != 2 || out.Models[0].ID != "draft-model" || out.Models[0].Published != nil ||
		out.Models[1].Draft != nil || out.Models[1].Published == nil || out.Models[1].Published.Provider != "Provider" {
		t.Fatalf("model projection dropped versions: %+v", out.Models)
	}
	if len(out.Tools) != 2 || out.Tools[0].Draft == nil || out.Tools[0].Draft.DefinitionPinned ||
		out.Tools[0].Published == nil || !out.Tools[0].Published.DefinitionPinned || out.Tools[0].Published.Protocol != "mcp_http" ||
		!out.Tools[0].Published.HighImpact || out.Tools[0].Published.ActionCount != 1 || out.Tools[1].Published.Protocol != "json" {
		t.Fatalf("MCP tool projection was not versioned: %+v", out.Tools)
	}
	for _, omitted := range []string{
		"private-", historical, current, strings.Repeat("b", 64), "endpointRef", "sourceRef", "definitionDigests",
		"principalIds", "documentIds", "upstreamModel", "configuration", "Stale activity", "Historical activity", "Changed activity revision",
	} {
		if strings.Contains(body, omitted) {
			t.Fatalf("inventory response exposed %q outside its projection", omitted)
		}
	}

	observe(f, "waiting", digest, idleToken, "decision", aisecurity.Execution{Outcome: "not_attempted"})
	withDecision, _ := read()
	if withDecision.Coverage.ReportingApps != 1 || withDecision.Coverage.ExecutionApps != 0 ||
		withDecision.Coverage.OutputHeldApps != 0 || !withDecision.Applications[2].Coverage.RecentReport {
		t.Fatalf("decision-only evidence counted as execution or did not count as reporting: %+v", withDecision.Coverage)
	}
	_, err = f.pool.Exec(ctx, "UPDATE plume.ai_security_runtime_sources SET last_seen=now()-interval '8 days' WHERE id=$1", idleSource.ID)
	must(err)
	staleCoverage, _ := read()
	if staleCoverage.Coverage.AuthorizedApps != 1 || staleCoverage.Coverage.ReportingApps != 0 ||
		staleCoverage.Applications[2].Coverage.LastReportAt == nil {
		t.Fatalf("stale source lost history or counted as recent: %+v", staleCoverage.Applications[2].Coverage)
	}
	_, blocked := issue(f, "support", digest, "private-blocking-source")
	observe(f, "support", digest, blocked, "completed", aisecurity.Execution{Attempted: true, Outcome: "blocked_output"})
	withCompletion, _ := read()
	wanted := store.AIPublishedCoverage{
		WindowDays: 7, PublishedApps: 2, AuthorizedApps: 2, ReportingApps: 1, ExecutionApps: 1, OutputHeldApps: 1,
	}
	if withCompletion.Coverage != wanted || !withCompletion.Applications[1].Coverage.OutputHeldReceipt {
		t.Fatalf("completed blocked output evidence was omitted or miscounted: %+v", withCompletion.Coverage)
	}
	overviewResponse := identityHTTPRequest(t, f.handler, "GET", "/api/v1/workspaces/"+f.ws.Slug+"/security-overview?days=30", "", f.viewerCookie, "", http.StatusOK)
	var snapshot store.SecurityOverview
	must(json.Unmarshal(overviewResponse.Body.Bytes(), &snapshot))
	if snapshot.AICoverage != wanted {
		t.Fatalf("dashboard coverage differs from current published inventory: %+v", snapshot.AICoverage)
	}
}

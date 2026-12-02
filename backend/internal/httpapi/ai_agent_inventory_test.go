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
	"github.com/hjh006/scarlet-plume/backend/pkg/gatewaygovernance"
)

func TestAIAgentInventoryHTTP(t *testing.T) {
	f, _, config, credential, token, task := taskLeaseHTTPSetup(t)
	other := newIdentityHTTPFixture(t)
	base := "/api/v1/workspaces/" + f.ws.Slug + "/ai-security/inventory/agents"
	now := time.Now().UTC()
	manifest := store.AIAgentInventoryManifest{
		SourceID: "pilot-agents", ObservedAt: now.Add(-time.Hour),
		Assets: []store.AIAgentObservedAsset{{ID: "found", Name: "Pilot", Platform: "dify", Environment: "test", ApplicationID: "unseen-app"}},
	}
	payload := gatewayHTTPJSON(t, manifest)
	identityHTTPRequest(t, f.handler, "GET", base, "", f.viewerCookie, "", http.StatusForbidden)
	identityHTTPRequest(t, f.handler, "GET", base, "", other.cookie, "", http.StatusNotFound)
	identityHTTPRequest(t, f.handler, "POST", base+"/import", payload, f.viewerCookie, "", http.StatusForbidden)
	identityHTTPRequest(t, f.handler, "POST", base+"/import", strings.TrimSuffix(payload, "}")+`,"token":"never-ingest"`+"}", f.cookie, "", http.StatusBadRequest)
	identityHTTPRequest(t, f.handler, "POST", base+"/import", payload, f.cookie, "", http.StatusNoContent)
	read := func() store.AIAgentInventory {
		t.Helper()
		r := identityHTTPRequest(t, f.handler, "GET", base+"?applicationId=app&principalId=principal", "", f.cookie, "", http.StatusOK)
		if r.Header().Get("Cache-Control") != "no-store" || strings.Contains(r.Body.String(), token) {
			t.Fatal("inventory leaked a credential or omitted cache policy")
		}
		var result store.AIAgentInventory
		if err := json.Unmarshal(r.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := read()
	if len(first.Sources) != 1 || first.Sources[0].Stale || !first.CanImport ||
		len(first.Applications) != 1 || first.Applications[0].Coverage != "unverified" ||
		first.Detail == nil || len(first.Detail.Paths) != 1 || !first.Detail.Paths[0].GatewayScoped ||
		len(first.Detail.Tasks) != 1 || first.Detail.Tasks[0].CreatedBy == nil ||
		*first.Detail.Tasks[0].CreatedBy != f.owner.ID || first.Detail.Tasks[0].CredentialID != credential.ID ||
		first.Detail.Tasks[0].LastReceiptAt != nil {
		t.Fatalf("invalid baseline inventory: %+v detail: %+v", first, first.Detail)
	}
	identityHTTPRequest(t, f.handler, "POST", base+"/import", payload, f.cookie, "", http.StatusNoContent)
	if replay := read(); !replay.Sources[0].ReceivedAt.Equal(first.Sources[0].ReceivedAt) {
		t.Fatal("replay advanced source time")
	}
	manifest.ObservedAt = manifest.ObservedAt.Add(-time.Minute)
	identityHTTPRequest(t, f.handler, "POST", base+"/import", gatewayHTTPJSON(t, manifest), f.cookie, "", http.StatusConflict)

	sourceToken := fmt.Sprintf("%x", sha256.Sum256([]byte(f.ws.Slug)))
	source, err := f.repo.CreateAISecurityRuntimeSource(t.Context(), f.ws.ID, f.owner.ID, store.AISecurityRuntimeSourceInput{
		Name: "Pilot runtime", ApplicationID: "app", CatalogDigest: config.CatalogDigest,
	}, sourceToken)
	if err != nil {
		t.Fatal(err)
	}
	observe := func(eventID, digest string) {
		t.Helper()
		record := aisecurity.AuditRecord{
			EventID: eventID, RequestID: "agent-inventory-evidence", Stage: "completed", ObservedAt: now,
			Decision: aisecurity.Decision{Outcome: "allow", Code: "allowed", CatalogVersion: "ai-security-v1",
				CatalogDigest: config.CatalogDigest, RequestDigest: strings.Repeat("c", 64), Kind: "model",
				ApplicationID: "app", PrincipalID: "principal", TaskID: task.ID, TaskPurpose: task.Purpose, TaskScopeDigest: digest},
			Execution: aisecurity.Execution{Attempted: true, Outcome: "succeeded", HTTPStatus: 200},
		}
		if _, err := f.repo.ReceiveAISecurityRuntimeEvent(t.Context(), sourceToken, record); err != nil {
			t.Fatal(err)
		}
	}
	observe(strings.Repeat("b", 32), strings.Repeat("b", 64))
	if receipt := read().Detail.Tasks[0]; receipt.LastReceiptAt != nil {
		t.Fatal("different task scope was reported as an attributed receipt")
	}
	observe(strings.Repeat("a", 32), task.ScopeDigest)
	attributed := read()
	if receipt := attributed.Detail.Tasks[0]; receipt.LastReceiptAt == nil || receipt.LastReceiptSourceID == nil ||
		*receipt.LastReceiptSourceID != source.ID || receipt.LastReceiptOutcome != "succeeded" ||
		attributed.Applications[0].Coverage != "observed_execution" {
		t.Fatalf("valid task receipt was omitted: %+v", receipt)
	}
	if err := f.repo.RevokeAISecurityRuntimeSource(t.Context(), f.ws.ID, f.owner.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	if revoked := read(); revoked.Detail.Tasks[0].LastReceiptAt != nil || revoked.Applications[0].Coverage != "unverified" {
		t.Fatal("revoked source remained current")
	}

	control := strings.Repeat("inventory-fixture-control-", 2)
	t.Setenv("SCARLET_GATEWAY_CONTROL_TOKENS", gatewayHTTPJSON(t, map[string]string{f.ws.Slug: control}))
	machine := func(path string, body any) []byte {
		t.Helper()
		return identityHTTPRequest(t, f.handler, "POST", "/api/v1/internal/ai-gateway"+path,
			gatewayHTTPJSON(t, body), nil, control, http.StatusOK).Body.Bytes()
	}
	fact := gatewaygovernance.TaskCheckInput{
		TaskContext: gatewaygovernance.TaskContext{TaskID: task.ID, TaskStepID: "inventory-test-step-001",
			TaskStepDigest: strings.Repeat("d", 64), LeaseProtocolVersion: gatewaygovernance.TaskLeaseProtocolVersion},
		WorkspaceSlug: f.ws.Slug, TokenHash: sessionHash(token), ApplicationID: "app", PrincipalID: "principal",
		CatalogDigest: config.CatalogDigest, Kind: "model", ModelID: "model",
	}
	var grant gatewaygovernance.TaskGrant
	if err := json.Unmarshal(machine("/task/check", fact), &grant); err != nil {
		t.Fatal(err)
	}
	fact.LeaseChainDigest = grant.LeaseChainDigest
	machine("/task/steps/admit", fact)
	var admission store.GatewayAuthorization
	if err := json.Unmarshal(machine("/authorize", store.GatewayAuthorizeInput{
		TaskContext: fact.TaskContext, WorkspaceSlug: f.ws.Slug, TokenHash: fact.TokenHash,
		ApplicationID: "app", PrincipalID: "principal", Kind: "model", ModelID: "model",
		RequestID: fact.TaskStepID, RequestDigest: fact.TaskStepDigest, CatalogDigest: config.CatalogDigest,
		InputBytes: 2, MaxOutputTokens: 8,
	}), &admission); err != nil {
		t.Fatal(err)
	}
	audit := aisecurity.AuditRecord{
		AttemptID: "inventory-test-attempt-001", EventID: "inventory-test-event-001", RequestID: fact.TaskStepID,
		Stage: "completed", RuntimeProtocolVersion: aisecurity.RuntimeProtocolVersion, InspectionVersion: aisecurity.InspectionVersion,
		ObservedAt: time.Now().UTC(),
		Decision: aisecurity.Decision{TaskID: task.ID, TaskPurpose: task.Purpose, TaskScopeDigest: task.ScopeDigest,
			LeaseChainDigest: grant.LeaseChainDigest, LeaseProtocolVersion: grant.LeaseProtocolVersion,
			Kind: "model", Outcome: "allow", CatalogDigest: config.CatalogDigest, RequestDigest: fact.TaskStepDigest,
			ApplicationID: "app", PrincipalID: "principal", Categories: []string{}, AllowedDocumentIDs: []string{}},
		Execution: aisecurity.Execution{Attempted: true, Outcome: "succeeded", HTTPStatus: 200},
	}
	machine("/settle", store.GatewaySettlement{
		WorkspaceSlug: f.ws.Slug, ReservationID: admission.ReservationID, RequestDigest: fact.TaskStepDigest, Audit: &audit,
	})
	rawAudit, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	machine("/task/steps/complete", gatewaygovernance.TaskCompleteInput{
		TaskCheckInput: fact, Audit: rawAudit, Sources: []gatewaygovernance.TaskSource{},
	})
	if gateway := read().Detail.Tasks[0]; gateway.LastReceiptAuditSequence == nil || gateway.LastReceiptAt == nil ||
		gateway.LastReceiptSourceID != nil || gateway.LastReceiptOutcome != "succeeded" {
		t.Fatalf("gateway completion was omitted: %+v", gateway)
	}
}

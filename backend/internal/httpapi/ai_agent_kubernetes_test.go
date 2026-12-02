package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
	"github.com/hjh006/scarlet-plume/backend/pkg/aiagentinventory"
)

func TestAIAgentKubernetesInventoryHTTP(t *testing.T) {
	f := newIdentityHTTPFixture(t)
	other := newIdentityHTTPFixture(t)
	base := "/api/v1/workspaces/" + f.ws.Slug + "/ai-security/inventory/agents"
	const registration = `{"sourceId":"primary","namespace":"pilot"}`
	identityHTTPRequest(t, f.handler, "POST", base+"/kubernetes", registration, f.viewerCookie, "", http.StatusForbidden)
	created := identityHTTPRequest(t, f.handler, "POST", base+"/kubernetes", registration, f.cookie, "", http.StatusCreated)
	var issued struct {
		Source store.AIAgentKubernetesSource `json:"source"`
		Token  string                        `json:"token"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &issued); err != nil || issued.Source.SourceID != "k8s:primary" ||
		!strings.HasPrefix(issued.Token, aiagentinventory.KubernetesTokenPrefix) || issued.Source.ObservedAt != nil {
		t.Fatalf("invalid Kubernetes source registration, decode=%v", err)
	}
	input := `{"kind":"DeploymentList","apiVersion":"apps/v1","metadata":{},"items":[
		{"metadata":{"namespace":"pilot","uid":"u1","name":"billing-agent","labels":{"scarletplume.io/ai-agent":"true"},"annotations":{"scarletplume.io/environment":"test","scarletplume.io/application-id":"billing","ignored":"do-not-export"}},"spec":{"ignored":"do-not-export"}},
		{"metadata":{"namespace":"pilot","uid":"u2","name":"unmarked"}}
	]}`
	observation, err := aiagentinventory.ReadDeployments(strings.NewReader(input), "pilot", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	report := gatewayHTTPJSON(t, observation)
	if strings.Contains(report, "do-not-export") || strings.Contains(report, "unmarked") {
		t.Fatal("unapproved deployment fields left the collector")
	}
	ingest := aiagentinventory.KubernetesPath
	identityHTTPRequest(t, f.handler, "POST", ingest, report, f.cookie, issued.Token, http.StatusForbidden)
	identityHTTPRequest(t, f.handler, "POST", ingest, report, nil, "", http.StatusUnauthorized)
	observation.Namespace = "other"
	identityHTTPRequest(t, f.handler, "POST", ingest, gatewayHTTPJSON(t, observation), nil, issued.Token, http.StatusForbidden)
	identityHTTPRequest(t, f.handler, "POST", ingest, report, nil, issued.Token, http.StatusNoContent)
	identityHTTPRequest(t, f.handler, "POST", ingest, report, nil, issued.Token, http.StatusNoContent)
	observation.Namespace, observation.DeploymentCount = "pilot", 3
	identityHTTPRequest(t, f.handler, "POST", ingest, gatewayHTTPJSON(t, observation), nil, issued.Token, http.StatusConflict)
	identityHTTPRequest(t, f.handler, "POST", base+"/import", gatewayHTTPJSON(t, store.AIAgentInventoryManifest{
		SourceID: issued.Source.SourceID, Assets: observation.Assets, ObservedAt: time.Now().UTC(),
	}), f.cookie, "", http.StatusBadRequest)
	observe := func(f identityHTTPFixture, endpoint string) store.AIAgentInventory {
		t.Helper()
		response := identityHTTPRequest(t, f.handler, "GET", endpoint, "", f.cookie, "", http.StatusOK)
		var inventory store.AIAgentInventory
		if err := json.Unmarshal(response.Body.Bytes(), &inventory); err != nil || strings.Contains(response.Body.String(), issued.Token) {
			t.Fatal("invalid inventory response or credentials shown after issue")
		}
		return inventory
	}
	inventory := observe(f, base)
	if len(inventory.Kubernetes) != 1 || !inventory.Kubernetes[0].Active || inventory.Kubernetes[0].DeploymentCount == nil ||
		*inventory.Kubernetes[0].DeploymentCount != 2 || len(inventory.Sources) != 1 || inventory.Sources[0].Stale ||
		len(inventory.Sources[0].Assets) != 1 || inventory.Sources[0].Assets[0].ApplicationID != "billing" {
		t.Fatalf("missing source scope or observation: %+v", inventory)
	}
	if unrelated := observe(other, "/api/v1/workspaces/"+other.ws.Slug+"/ai-security/inventory/agents"); len(unrelated.Kubernetes)+len(unrelated.Sources) != 0 {
		t.Fatal("source escaped workspace scope")
	}
	identityHTTPRequest(t, f.handler, "POST", base+"/kubernetes/k8s:primary/revoke", "", f.cookie, "", http.StatusNoContent)
	identityHTTPRequest(t, f.handler, "POST", ingest, report, nil, issued.Token, http.StatusUnauthorized)
	revoked := observe(f, base)
	if revoked.Kubernetes[0].Active || !revoked.Sources[0].Stale {
		t.Fatal("revoked source remained active")
	}
}

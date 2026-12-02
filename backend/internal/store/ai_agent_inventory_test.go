package store

import (
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestAIAgentInventoryCatalogScope(t *testing.T) {
	now := time.Now().UTC()
	future, expired := now.Add(time.Hour), now.Add(-time.Minute)
	app := aisecurity.Application{ID: "agent", Enabled: true, PrincipalIDs: []string{"active", "expired", "one-sided"},
		ModelIDs:    []string{"permitted", "wrong-region"},
		DocumentIDs: []string{"permitted", "expired", "unpinned", "private"}, ToolIDs: []string{"approve", "other-principal"}}
	c := aisecurity.DefaultConfig()
	c.Policy.RequireAuthorizationLeases = true
	c.Policy.RequirePinnedSourceContent = true
	c.Policy.AllowedModelRegions = []string{"approved-region"}
	c.Applications = []aisecurity.Application{app}
	c.Principals = []aisecurity.Principal{
		{ID: "active", Enabled: true, ApplicationIDs: []string{app.ID}, AuthorizationExpiresAt: &future},
		{ID: "expired", Enabled: true, ApplicationIDs: []string{app.ID}, AuthorizationExpiresAt: &expired},
		{ID: "one-sided", Enabled: true, AuthorizationExpiresAt: &future},
	}
	c.Models = []aisecurity.Model{
		{ID: "permitted", Enabled: true, Region: "approved-region", AllowedApplicationIDs: []string{app.ID}},
		{ID: "wrong-region", Enabled: true, Region: "unapproved-region", AllowedApplicationIDs: []string{app.ID}},
	}
	c.Tools = []aisecurity.Tool{
		{ID: "approve", Enabled: true, AllowedApplicationIDs: []string{app.ID}, AllowedPrincipalIDs: []string{"active"},
			Actions: []string{"read"}, Targets: []string{"approved-target"}, HighImpact: true},
		{ID: "other-principal", Enabled: true, AllowedApplicationIDs: []string{app.ID}, AllowedPrincipalIDs: []string{"one-sided"},
			Actions: []string{"read"}, Targets: []string{"approved-target"}},
	}
	c.Documents = []aisecurity.Document{
		{ID: "permitted", Enabled: true, KnowledgeBaseID: "private-source", IntegrityDigest: "snapshot",
			AllowedPrincipalIDs: []string{"active"}, AuthorizationExpiresAt: &future, UsePolicy: &aisecurity.DataUsePolicy{AllowedPurposes: []string{"support"}}},
		{ID: "expired", Enabled: true, IntegrityDigest: "snapshot", AllowedPrincipalIDs: []string{"active"}, AuthorizationExpiresAt: &expired},
		{ID: "unpinned", Enabled: true, AllowedPrincipalIDs: []string{"active"}, AuthorizationExpiresAt: &future},
		{ID: "private", Enabled: true, IntegrityDigest: "snapshot", AllowedPrincipalIDs: []string{"one-sided"}, AuthorizationExpiresAt: &future},
	}
	gw := GatewayConfig{Enabled: true, CatalogDigest: "current", Applications: []GatewayApplication{
		{ID: app.ID, Enabled: true, PrincipalID: "active", ModelIDs: []string{"permitted"}, AllowRag: true},
	}}
	scope, err := aiAgentInventoryDetail(c, gw, "current", app, "active", now)
	if err != nil || len(scope.Paths) != 3 ||
		scope.Paths[0].Kind != "model" || !scope.Paths[0].GatewayScoped ||
		scope.Paths[1].ID != "approve" || !scope.Paths[1].HighImpact || scope.Paths[1].GatewayScoped ||
		scope.Paths[2].KnowledgeBaseID != "private-source" || !scope.Paths[2].TaskRequired || !scope.Paths[2].GatewayScoped {
		t.Fatalf("catalog scope mismatch: %+v, %v", scope, err)
	}
	inactive, err := aiAgentInventoryDetail(c, gw, "current", app, "expired", now)
	if err != nil || len(inactive.Paths) != 0 || inactive.Principals[1].Status != "lease_inactive" ||
		inactive.Principals[2].Status != "one_sided" {
		t.Fatalf("inactive or one-sided authorization was accepted: %+v, %v", inactive, err)
	}
	historical, err := aiAgentInventoryDetail(c, gw, "new-catalog", app, "active", now)
	if err != nil || len(historical.Paths) != 3 || historical.Paths[0].GatewayScoped || historical.Paths[2].GatewayScoped {
		t.Fatalf("stale gateway configuration appeared current: %+v, %v", historical, err)
	}
}

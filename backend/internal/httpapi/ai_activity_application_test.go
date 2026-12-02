package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestAIActivityApplicationHTTP(t *testing.T) {
	f := newIdentityHTTPFixture(t)
	ctx := t.Context()
	asset, err := f.repo.CreateAsset(ctx, f.ws.ID, "Support documents", "Pilot", "Support")
	if err != nil {
		t.Fatal(err)
	}
	activity, err := f.repo.CreateActivity(ctx, f.ws.ID, f.owner.ID, store.ActivityInput{
		AssetID: asset.ID, Name: "Support pilot", Kind: "ai", Purpose: "Approved knowledge retrieval",
	})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v1/workspaces/%s/activities/%d/ai-application", f.ws.Slug, activity.ID)
	decode := func(method, body string, cookie *http.Cookie) (out store.AIActivityApplicationState) {
		t.Helper()
		result := identityHTTPRequest(t, f.handler, method, path, body, cookie, "", http.StatusOK)
		if err := json.Unmarshal(result.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	identityHTTPRequest(t, f.handler, "GET", path, "", nil, "", http.StatusUnauthorized)
	if got := decode("GET", "", f.viewerCookie); got.Binding != nil || got.CatalogDigest != "" || got.Applications == nil || len(got.Applications) != 0 {
		t.Fatal("unexpected unbound response", got)
	}

	config := aisecurity.DefaultConfig()
	config.Applications = []aisecurity.Application{{ID: "support-app", Name: "Support app", Enabled: true}}
	digest := aisecurity.ConfigDigest(config)
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.pool.Exec(ctx, `INSERT INTO plume.ai_security_configurations(workspace_id,revision,configuration,updated_by,
		published_revision,published_configuration,published_digest,published_by,published_at) VALUES($1,1,$2,$3,1,$2,$4,$3,now())`,
		f.ws.ID, raw, f.owner.ID, digest)
	if err != nil {
		t.Fatal(err)
	}
	in := store.AIActivityApplicationInput{ApplicationID: "support-app", CatalogDigest: digest, ExpectedActivityRevision: activity.Revision}
	body := gatewayHTTPJSON(t, in)
	identityHTTPRequest(t, f.handler, "PUT", path, body, f.viewerCookie, "", http.StatusForbidden)
	got := decode("PUT", body, f.cookie)
	if got.ActivityID != activity.ID || got.AssetID != asset.ID || got.CatalogDigest != digest || len(got.Applications) != 1 ||
		got.Binding == nil || !got.Binding.Current || got.Binding.ApplicationID != in.ApplicationID || got.Binding.Revision != 1 {
		t.Fatal("unusable binding response", got)
	}
	identityHTTPRequest(t, f.handler, "PUT", path, body, f.cookie, "", http.StatusConflict)
	for _, missing := range []string{
		`{"catalogDigest":"","expectedActivityRevision":1,"expectedRevision":1}`,
		`{"applicationId":"","expectedActivityRevision":1,"expectedRevision":1}`,
		`{"applicationId":"","catalogDigest":"","expectedActivityRevision":1}`,
	} {
		identityHTTPRequest(t, f.handler, "PUT", path, missing, f.cookie, "", http.StatusBadRequest)
	}
	if got := decode("GET", "", f.viewerCookie); got.Binding == nil || !got.Binding.Current || got.Binding.Revision != 1 {
		t.Fatal("invalid requests changed the binding", got)
	}
	other := newIdentityHTTPFixture(t)
	foreignPath := fmt.Sprintf("/api/v1/workspaces/%s/activities/%d/ai-application", other.ws.Slug, activity.ID)
	identityHTTPRequest(t, f.handler, "GET", foreignPath, "", other.cookie, "", http.StatusNotFound)
	identityHTTPRequest(t, f.handler, "PUT", foreignPath, body, other.cookie, "", http.StatusNotFound)

	cleared := decode("PUT", `{"applicationId":"","catalogDigest":"","expectedActivityRevision":1,"expectedRevision":1}`, f.cookie)
	if cleared.Binding == nil || cleared.Binding.Current || cleared.Binding.ApplicationID != "" || cleared.Binding.CatalogDigest != "" || cleared.Binding.Revision != 2 {
		t.Fatal("clear did not return a tombstone", cleared)
	}
}

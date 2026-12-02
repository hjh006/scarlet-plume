package store

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestAIActivityApplicationBinding(t *testing.T) {
	f := assessmentSourceTestStore(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	asset, err := f.repo.CreateAsset(ctx, f.ws.ID, "Customer documents", "Pilot", "Data team")
	must(err)
	activity, err := f.repo.CreateActivity(ctx, f.ws.ID, f.user.ID, ActivityInput{
		AssetID: asset.ID, Name: "AI use", Kind: "ai", Purpose: "Approved customer support",
	})
	must(err)
	read := func(actor int64) AIActivityApplicationState {
		t.Helper()
		out, err := f.repo.AIActivityApplication(ctx, f.ws.ID, actor, activity.ID)
		must(err)
		return out
	}
	viewer := gatewayTestMember(t, f, "viewer")
	initial := read(viewer)
	if initial.Binding != nil || initial.CatalogDigest != "" || len(initial.Applications) != 0 || initial.ActivityRevision != 1 || initial.AssetID != asset.ID {
		t.Fatal("unexpected unbound state", initial)
	}

	draft := aisecurity.DefaultConfig()
	draft.Applications = []aisecurity.Application{{ID: "draft-app", Name: "Draft-only app", Enabled: true}}
	_, err = f.repo.SaveAISecurityConfiguration(ctx, f.ws.ID, f.user.ID, 0, draft)
	must(err)
	if got := read(viewer); got.CatalogDigest != "" || len(got.Applications) != 0 {
		t.Fatal("draft selected as a published application", got)
	}
	config := aisecurity.DefaultConfig()
	config.Applications = []aisecurity.Application{
		{ID: "published-app", Name: "Published app", Enabled: true},
		{ID: "disabled-app", Name: "Disabled app"},
	}
	publishFixture := func() string {
		t.Helper()
		body, err := json.Marshal(config)
		must(err)
		digest := aisecurity.ConfigDigest(config)
		_, err = f.pool.Exec(ctx, `UPDATE plume.ai_security_configurations SET published_revision=published_revision+1,
			published_configuration=$2,published_digest=$3,published_at=now() WHERE workspace_id=$1`, f.ws.ID, body, digest)
		must(err)
		return digest
	}
	digest := publishFixture()
	options := read(viewer)
	if options.CatalogDigest != digest || len(options.Applications) != 1 || options.Applications[0].ID != "published-app" {
		t.Fatal("published options included disabled or draft configuration", options)
	}

	input := AIActivityApplicationInput{ApplicationID: "published-app", CatalogDigest: digest, ExpectedActivityRevision: 1}
	operator := gatewayTestMember(t, f, "operator")
	for _, actor := range []int64{viewer, operator} {
		if _, err = f.repo.SaveAIActivityApplication(ctx, f.ws.ID, actor, activity.ID, input); !errors.Is(err, ErrForbidden) {
			t.Fatal("non-owner saved a binding", err)
		}
	}
	trySave := func(in AIActivityApplicationInput) (AIActivityApplicationState, error) {
		t.Helper()
		return f.repo.SaveAIActivityApplication(ctx, f.ws.ID, f.user.ID, activity.ID, in)
	}
	for _, applicationID := range []string{"draft-app", "disabled-app", "unregistered-app"} {
		invalid := input
		invalid.ApplicationID = applicationID
		if _, err = trySave(invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unusable application %q accepted: %v", applicationID, err)
		}
	}

	// Two writers using the unbound revision cannot both commit.
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := f.repo.SaveAIActivityApplication(ctx, f.ws.ID, f.user.ID, activity.ID, input)
			results <- err
		}()
	}
	first, second := <-results, <-results
	if !(first == nil && errors.Is(second, ErrConflict) || second == nil && errors.Is(first, ErrConflict)) {
		t.Fatal("concurrent writes did not preserve CAS", first, second)
	}
	bound := read(viewer)
	if bound.Binding == nil || !bound.Binding.Current || bound.Binding.Revision != 1 || bound.Binding.CatalogDigest != digest || bound.Binding.ActivityRevision != 1 {
		t.Fatal("binding missing or out of scope", bound)
	}
	input.ExpectedRevision = 1
	unchanged, err := trySave(input)
	must(err)
	if unchanged.Binding.Revision != 1 {
		t.Fatal("identical save advanced the binding", unchanged)
	}
	other := assessmentSourceTestStore(t)
	if _, err = f.repo.AIActivityApplication(ctx, other.ws.ID, other.user.ID, activity.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("activity visible from another workspace", err)
	}
	if _, err = f.repo.SaveAIActivityApplication(ctx, other.ws.ID, other.user.ID, activity.ID, input); !errors.Is(err, ErrNotFound) {
		t.Fatal("another workspace changed the binding", err)
	}

	changedActivity := ActivityUpdateInput{ActivityInput: activity.ActivityInput, Revision: activity.Revision}
	changedActivity.Name = "Revised AI use"
	activity, err = f.repo.UpdateActivity(ctx, f.ws.ID, f.user.ID, activity.ID, changedActivity)
	must(err)
	if got := read(viewer); got.Binding.Current || got.ActivityRevision != 2 {
		t.Fatal("activity edit did not stale the binding", got)
	}
	if _, err = trySave(input); !errors.Is(err, ErrConflict) {
		t.Fatal("stale activity revision accepted", err)
	}
	input.ExpectedActivityRevision = activity.Revision
	reconfirmed, err := trySave(input)
	must(err)
	if !reconfirmed.Binding.Current || reconfirmed.Binding.Revision != 2 {
		t.Fatal("reconfirmation did not pin the new activity revision", reconfirmed)
	}
	input.ExpectedRevision = reconfirmed.Binding.Revision
	config.Applications[0].Version = "v2"
	newDigest := publishFixture()
	if got := read(viewer); got.Binding.Current || got.CatalogDigest != newDigest || got.Binding.CatalogDigest != digest {
		t.Fatal("publishing a new digest either rewrote history or left an old binding current", got)
	}
	if _, err = trySave(input); !errors.Is(err, ErrConflict) {
		t.Fatal("stale catalog digest accepted", err)
	}
	input.CatalogDigest = newDigest
	rebound, err := trySave(input)
	must(err)
	if !rebound.Binding.Current || rebound.Binding.Revision != 3 {
		t.Fatal("rebind did not pin the new published catalog", rebound)
	}

	changedActivity = ActivityUpdateInput{ActivityInput: activity.ActivityInput, Revision: activity.Revision}
	changedActivity.Kind = "internal"
	activity, err = f.repo.UpdateActivity(ctx, f.ws.ID, f.user.ID, activity.ID, changedActivity)
	must(err)
	if got := read(viewer); got.Binding.Current || got.CatalogDigest != "" || len(got.Applications) != 0 {
		t.Fatal("non-AI activity treated as usable", got)
	}
	input.ExpectedActivityRevision = activity.Revision
	input.ExpectedRevision = rebound.Binding.Revision
	if _, err = trySave(input); !errors.Is(err, ErrInvalid) {
		t.Fatal("non-AI activity bound", err)
	}
	input.ApplicationID, input.CatalogDigest = "", ""
	cleared, err := trySave(input)
	must(err)
	if cleared.Binding == nil || cleared.Binding.Current || cleared.Binding.Revision != 4 || cleared.Binding.ApplicationID != "" || cleared.Binding.CatalogDigest != "" {
		t.Fatal("clear failed to retain a CAS tombstone", cleared)
	}
	if _, err = trySave(input); !errors.Is(err, ErrConflict) {
		t.Fatal("tombstone revision ignored", err)
	}
	input.ExpectedRevision = cleared.Binding.Revision
	_, err = trySave(input)
	must(err)
	page, err := f.repo.GatewayAudit(ctx, f.ws.ID, viewer, 0, 20)
	must(err)
	if !page.Valid || len(page.Items) != 4 || page.Items[0].Action != "ai.activity_application_bound" || page.Items[3].Action != "ai.activity_application_cleared" {
		t.Fatal("binding changes did not preserve exactly one audit event per mutation", page.Items)
	}
}

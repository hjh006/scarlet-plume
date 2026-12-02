package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
	"github.com/hjh006/scarlet-plume/backend/pkg/aiendpointdiscovery"
	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestEndpointAIInventoryHTTPBoundariesAndLatestSnapshots(t *testing.T) {
	f, other := newIdentityHTTPFixture(t), newIdentityHTTPFixture(t)
	ctx := t.Context()
	path := func(f identityHTTPFixture) string {
		return "/api/v1/workspaces/" + f.ws.Slug + "/ai-security/endpoint-inventory"
	}
	read := func(f identityHTTPFixture) store.EndpointAIInventory {
		t.Helper()
		out := identityHTTPRequest(t, f.handler, "GET", path(f), "", f.viewerCookie, "", http.StatusOK)
		var inventory store.EndpointAIInventory
		if err := json.Unmarshal(out.Body.Bytes(), &inventory); err != nil || out.Header().Get("Cache-Control") != "no-store" || inventory.Items == nil || inventory.ReadAt.IsZero() {
			t.Fatal("invalid endpoint inventory projection", inventory, err)
		}
		if strings.Contains(out.Body.String(), "tokenDigest") || strings.Contains(out.Body.String(), "reportDigest") {
			t.Fatal("endpoint inventory exposed internal credential or snapshot metadata")
		}
		return inventory
	}
	issue := func(f identityHTTPFixture) (store.OperationsSource, string) {
		t.Helper()
		value, err := sessionToken()
		if err != nil {
			t.Fatal(err)
		}
		token := runtimeTokenPrefix + value
		source, err := f.repo.CreateOperationsSource(ctx, f.ws.ID, f.owner.ID, store.OperationsSourceInput{Name: "Synthetic endpoint discovery", Kind: "security_events", OwnerTeam: "Security"}, sessionHash(token))
		if err != nil {
			t.Fatal(err)
		}
		return source, token
	}
	post := func(report aiendpointdiscovery.Report, token string, status int) store.EndpointAIReceipt {
		t.Helper()
		out := identityHTTPRequest(t, f.handler, "POST", endpointAIDiscoveryPath, gatewayHTTPJSON(t, report), nil, token, status)
		var receipt store.EndpointAIReceipt
		if status == http.StatusOK {
			if err := json.Unmarshal(out.Body.Bytes(), &receipt); err != nil || receipt.ReceivedAt.IsZero() || strings.Contains(out.Body.String(), token) {
				t.Fatal("invalid endpoint receipt", receipt, err)
			}
		}
		return receipt
	}

	if empty := read(f); empty.PublishedCatalog || empty.HasMore || len(empty.Items) != 0 || empty.Limit != 100 {
		t.Fatal("empty workspace fabricated findings", empty)
	}
	identityHTTPRequest(t, f.handler, "GET", path(f), "", nil, "", http.StatusUnauthorized)
	identityHTTPRequest(t, f.handler, "GET", path(f), "", other.viewerCookie, "", http.StatusNotFound)
	source, token := issue(f)
	otherSource, otherToken := issue(other)
	now := time.Now().UTC().Truncate(time.Microsecond)
	report := aiendpointdiscovery.Report{
		DeviceRef: strings.Repeat("a", 64), OS: "darwin", ObservedAt: now.Add(-time.Minute), ProcessScan: aiendpointdiscovery.Complete,
		Tools: []string{"cursor", "codex", "claude"}, SkillScans: []aiendpointdiscovery.SkillScan{
			{Runtime: "codex", Status: aiendpointdiscovery.Partial}, {Runtime: "claude", Status: aiendpointdiscovery.Unavailable},
		}, Skills: []aiendpointdiscovery.Skill{{Runtime: "codex", Name: "triage-playbook"}},
	}
	post(report, "", http.StatusUnauthorized)
	identityHTTPRequest(t, f.handler, "POST", endpointAIDiscoveryPath, gatewayHTTPJSON(t, report), f.cookie, "", http.StatusUnauthorized)
	body := gatewayHTTPJSON(t, report)
	for _, unsafe := range []string{
		`{"workspaceId":2,` + body[1:],
		`{"hostname":"private-host",` + body[1:],
		strings.Replace(body, `"name":"triage-playbook"`, `"name":"triage-playbook","path":"/private/file"`, 1),
		strings.Replace(body, `"name":"triage-playbook"`, `"name":"../private/file"`, 1),
		strings.Replace(body, `"cursor"`, `"unknown-application"`, 1),
	} {
		identityHTTPRequest(t, f.handler, "POST", endpointAIDiscoveryPath, unsafe, nil, token, http.StatusBadRequest)
	}
	for _, invalid := range []time.Time{now.Add(-8 * 24 * time.Hour), now.Add(6 * time.Minute)} {
		changed := report
		changed.ObservedAt = invalid
		post(changed, token, http.StatusBadRequest)
	}
	first := post(report, token, http.StatusOK)
	if first.Replayed {
		t.Fatal("first report incorrectly replayed")
	}
	permuted := report
	permuted.Tools = []string{"claude", "cursor", "codex"}
	permuted.SkillScans = []aiendpointdiscovery.SkillScan{report.SkillScans[1], report.SkillScans[0]}
	replay := post(permuted, token, http.StatusOK)
	if !replay.Replayed || !replay.ReceivedAt.Equal(first.ReceivedAt) {
		t.Fatal("replay rewrote latest snapshot or timestamp", first, replay)
	}
	permuted.Tools = []string{"codex"}
	post(permuted, token, http.StatusConflict)
	permuted.ObservedAt = report.ObservedAt.Add(-time.Second)
	post(permuted, token, http.StatusConflict)
	post(report, otherToken, http.StatusOK)
	foreign := read(other)
	if len(foreign.Items) != 1 || foreign.Items[0].SourceID != otherSource.ID {
		t.Fatal("source identity was not scoped to its workspace", foreign)
	}
	provisional := read(f)
	if len(provisional.Items) != 1 || provisional.Items[0].SourceID != source.ID || provisional.Items[0].Tools[0].Management != "unverified" {
		t.Fatal("unpublished catalog or cross-workspace handling was incorrect", provisional)
	}

	config := aisecurity.DefaultConfig()
	config.Applications = []aisecurity.Application{{ID: "codex", Enabled: true}, {ID: "claude", Enabled: false}, {ID: "Cursor", Enabled: true}}
	if _, err := f.pool.Exec(ctx, `INSERT INTO plume.ai_security_configurations(workspace_id,revision,configuration,updated_by,
		published_revision,published_configuration,published_digest,published_by,published_at) VALUES($1,1,$2,$3,1,$2,$4,$3,now())`,
		f.ws.ID, gatewayHTTPJSON(t, config), f.owner.ID, aisecurity.ConfigDigest(config)); err != nil {
		t.Fatal(err)
	}
	stale := report
	stale.DeviceRef, stale.ObservedAt = strings.Repeat("b", 64), now.Add(-25*time.Hour)
	stale.ProcessScan, stale.Tools = aiendpointdiscovery.Unavailable, nil
	post(stale, token, http.StatusOK)
	view := read(f)
	if len(view.Items) != 2 || !view.PublishedCatalog || !view.Items[0].SourceActive || !view.Items[0].Fresh || view.Items[1].Fresh || !view.Items[1].SourceActive ||
		view.Items[1].ProcessScan != aiendpointdiscovery.Unavailable || len(view.Items[1].Tools) != 0 || view.Items[0].Skills[0].Name != "triage-playbook" {
		t.Fatal("unexpected freshness, collection coverage, or scope", view)
	}
	for _, tool := range view.Items[0].Tools {
		if (tool.ID == "codex" && tool.Management != "registered") || (tool.ID != "codex" && tool.Management != "unmanaged") || tool.Name == "" {
			t.Fatal("catalog failed exact enabled application matching", tool)
		}
	}
	permuted.ObservedAt = now
	post(permuted, token, http.StatusOK)
	if updated := read(f); len(updated.Items) != 2 || len(updated.Items[0].Tools) != 1 || updated.Items[0].Tools[0].ID != "codex" {
		t.Fatal("newer snapshot didn't replace older tool clues", updated)
	}
	if err := f.repo.RevokeOperationsSource(ctx, f.ws.ID, f.owner.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	post(permuted, token, http.StatusUnauthorized)
	if historical := read(f); len(historical.Items) != 2 || historical.Items[0].SourceActive || historical.Items[1].SourceActive {
		t.Fatal("revocation lost history or kept source active", historical)
	}
}

func TestEndpointAIReviewHTTPBindsObservationMarkerAndWorkspace(t *testing.T) {
	f, other := newIdentityHTTPFixture(t), newIdentityHTTPFixture(t)
	base := "/api/v1/workspaces/" + f.ws.Slug + "/ai-security/endpoint-inventory"
	tokenValue, err := sessionToken()
	if err != nil {
		t.Fatal(err)
	}
	token := runtimeTokenPrefix + tokenValue
	source, err := f.repo.CreateOperationsSource(t.Context(), f.ws.ID, f.owner.ID,
		store.OperationsSourceInput{Name: "Endpoint review fixture", Kind: "security_events", OwnerTeam: "Security"}, sessionHash(token))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	report := aiendpointdiscovery.Report{
		DeviceRef: strings.Repeat("c", 64), OS: "windows", ObservedAt: now, ProcessScan: aiendpointdiscovery.Complete,
		Tools: []string{"codex"}, SkillScans: []aiendpointdiscovery.SkillScan{{Runtime: "codex", Status: aiendpointdiscovery.Complete}},
		Skills: []aiendpointdiscovery.Skill{
			{Runtime: "codex", Name: "support-playbook", MarkerDigest: strings.Repeat("a", 64)},
			{Runtime: "codex", Name: "legacy-skill"},
		},
	}
	post := func(status int) {
		t.Helper()
		identityHTTPRequest(t, f.handler, "POST", endpointAIDiscoveryPath, gatewayHTTPJSON(t, report), nil, token, status)
	}
	read := func() store.EndpointAIObservation {
		t.Helper()
		w := identityHTTPRequest(t, f.handler, "GET", base, "", f.cookie, "", 200)
		var inventory store.EndpointAIInventory
		if err := json.Unmarshal(w.Body.Bytes(), &inventory); err != nil || !inventory.CanReview || len(inventory.Items) != 1 {
			t.Fatal("invalid owner inventory", err, inventory)
		}
		return inventory.Items[0]
	}
	send := func(input store.EndpointAIReviewInput, status int) {
		t.Helper()
		identityHTTPRequest(t, f.handler, "PUT", base+"/review", gatewayHTTPJSON(t, input), f.cookie, "", status)
	}
	post(200)
	in := store.EndpointAIReviewInput{
		SourceID: source.ID, DeviceRef: report.DeviceRef, Kind: "skill", ItemKey: "codex/support-playbook",
		MarkerDigest: report.Skills[0].MarkerDigest, ObservedAt: report.ObservedAt,
		Status: "approved", Reason: "Matched the reviewed marker",
	}
	body := gatewayHTTPJSON(t, in)
	identityHTTPRequest(t, f.handler, "PUT", base+"/review", body, f.viewerCookie, "", 403)
	identityHTTPRequest(t, f.handler, "PUT", base+"/review", body, other.cookie, "", 404)
	identityHTTPRequest(t, f.handler, "PUT", base+"/review", body, nil, token, 403)
	forged := in
	forged.MarkerDigest = strings.Repeat("b", 64)
	send(forged, 409)
	legacy := in
	legacy.ItemKey, legacy.MarkerDigest = "codex/legacy-skill", ""
	send(legacy, 400)
	legacy.Status = "risk"
	send(legacy, 204)
	send(in, 204)
	send(in, 409)
	first := read().Skills[1]
	if first.Review == nil || first.Review.Revision != 1 || first.Review.Status != "approved" ||
		first.Review.Owner != f.owner.Username || first.Review.StaleReason != "" || first.Change != nil {
		t.Fatal("approved state not scoped to observed marker and reviewer", first)
	}

	report.Skills[0].MarkerDigest = strings.Repeat("b", 64)
	post(409)
	report.ObservedAt = report.ObservedAt.Add(time.Second)
	post(200)
	usingOldObservation := in
	usingOldObservation.ExpectedRevision = 1
	send(usingOldObservation, 409)
	newObservation := read().Skills[1]
	if newObservation.Change == nil || newObservation.Change.PreviousDigest != in.MarkerDigest ||
		!newObservation.Change.ChangedAt.Equal(report.ObservedAt) || newObservation.Review.StaleReason != "marker_changed" {
		t.Fatal("marker replacement did not reopen its review", newObservation)
	}
	report.ObservedAt = report.ObservedAt.Add(time.Second)
	post(200)
	if read().Skills[1].Change == nil {
		t.Fatal("unchanged scan hid the last detected change")
	}

	exception := in
	exception.ExpectedRevision = 1
	exception.MarkerDigest = report.Skills[0].MarkerDigest
	exception.ObservedAt = report.ObservedAt
	exception.Status = "exception"
	expiry := now.Add(91 * 24 * time.Hour)
	exception.ExceptionUntil = &expiry
	send(exception, 400)
	expiry = now.Add(time.Hour)
	send(exception, 204)
	if review := read().Skills[1].Review; review.Status != "exception" || review.StaleReason != "" || review.Revision != 2 {
		t.Fatal("fresh bounded exception incorrect", review)
	}
	if _, err := f.pool.Exec(t.Context(), `
		UPDATE plume.ai_endpoint_reviews SET exception_until=clock_timestamp()-interval '1 minute'
		WHERE workspace_id=$1 AND source_id=$2 AND status='exception'
	`, f.ws.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	if review := read().Skills[1].Review; review.StaleReason != "exception_expired" {
		t.Fatal("expired exception appears active", review)
	}

	tool := in
	tool.Kind, tool.ItemKey, tool.MarkerDigest, tool.ObservedAt = "tool", "codex", "", report.ObservedAt
	tool.Status = "risk"
	send(tool, 204)
	if review := read().Tools[0].Review; review == nil || review.Status != "risk" {
		t.Fatal("tool review missing", review)
	}
	if err := f.repo.RevokeOperationsSource(t.Context(), f.ws.ID, f.owner.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	tool.ExpectedRevision = 1
	send(tool, 409)
}

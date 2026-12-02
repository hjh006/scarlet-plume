package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

func TestSecurityOverviewBucketsDecisionAttemptsAndSecurityEventReceipts(t *testing.T) {
	f := newIdentityHTTPFixture(t)
	foreign := newIdentityHTTPFixture(t)
	ctx := t.Context()
	base := "/api/v1/workspaces/" + f.ws.Slug + "/security-overview"
	zone := time.FixedZone("UTC+08:00", 8*60*60)
	now := time.Now().In(zone)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, zone)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	overview := func(query string) store.SecurityOverview {
		t.Helper()
		r := identityHTTPRequest(t, f.handler, http.MethodGet, base+query, "", f.viewerCookie, "", 200)
		var result store.SecurityOverview
		must(json.Unmarshal(r.Body.Bytes(), &result))
		if r.Header().Get("Cache-Control") != "no-store" || strings.Contains(r.Body.String(), "fixture-request") {
			t.Fatal("overview exposes workspace details or is cacheable")
		}
		return result
	}
	if empty := overview(""); empty.Counts != (store.SecurityOverviewCounts{}) ||
		empty.AICoverage != (store.AIPublishedCoverage{WindowDays: 7}) || len(empty.Trend) != 7 {
		t.Fatalf("empty workspace overview = %+v", empty)
	}
	identityHTTPRequest(t, f.handler, http.MethodGet, base, "", nil, "", 401)
	identityHTTPRequest(t, f.handler, http.MethodGet, base, "", foreign.cookie, "", 404)
	for _, query := range []string{"?days=", "?days=8", "?days=7&days=30", "?days=30&bad=%GG"} {
		identityHTTPRequest(t, f.handler, http.MethodGet, base+query, "", f.cookie, "", 400)
	}

	digest := strings.Repeat("a", 64)
	// A catalog can have empty fields serialized as JSON null.
	_, err := f.pool.Exec(ctx, `INSERT INTO plume.ai_security_configurations
		(workspace_id,revision,configuration,updated_by,published_revision,published_digest)
		VALUES($1,1,'{"applications":[{"id":"app"}],"models":null,"tools":[{}],"documents":[{},{}]}',$2,1,$3)`,
		f.ws.ID, f.owner.ID, digest)
	must(err)
	source := func(tenant identityHTTPFixture, token string, revoked *time.Time) int64 {
		t.Helper()
		var id int64
		must(f.pool.QueryRow(ctx, `INSERT INTO plume.ai_security_runtime_sources
			(workspace_id,created_by,name,application_id,catalog_digest,token_hash,revoked_at)
			VALUES($1,$2,'Fixture','app',$3,$4,$5) RETURNING id`, tenant.ws.ID, tenant.owner.ID, digest, token, revoked).Scan(&id))
		return id
	}
	currentSource := source(f, strings.Repeat("b", 64), nil)
	revokedSource := source(f, strings.Repeat("c", 64), &now)
	foreignSource := source(foreign, strings.Repeat("d", 64), nil)
	receipt := func(sourceID int64, eventID, requestID, attemptID, stage, outcome string, receivedAt time.Time) {
		t.Helper()
		record := fmt.Sprintf(`{"requestId":%q,"attemptId":%q,"stage":%q,"decision":{"outcome":%q,"catalogDigest":%q,"requestDigest":%q}}`,
			requestID, attemptID, stage, outcome, digest, digest)
		_, err := f.pool.Exec(ctx, `INSERT INTO plume.ai_security_runtime_events
			(source_id,event_id,payload_digest,record,received_at) VALUES($1,$2,$3,$4,$5)`,
			sourceID, eventID, digest, record, receivedAt)
		must(err)
	}
	yesterday := today.Add(-24 * time.Hour)
	receipt(currentSource, "a1", "fixture-request", "one", "decision", "allow", yesterday)
	receipt(currentSource, "a1-copy", "fixture-request", "one", "decision", "allow", yesterday.Add(time.Hour))
	receipt(currentSource, "a1-prepare", "fixture-request", "one", "prepared", "allow", yesterday.Add(time.Hour))
	receipt(currentSource, "a1-complete", "fixture-request", "one", "completed", "deny", yesterday.Add(2*time.Hour))
	receipt(currentSource, "a2", "fixture-request", "two", "decision", "deny", today.Add(-time.Microsecond))
	receipt(currentSource, "a3", "fixture-request", "three", "decision", "allow", today)
	receipt(currentSource, "mixed-a", "conflict", "", "decision", "allow", today)
	receipt(currentSource, "mixed-b", "conflict", "", "decision", "deny", today)
	receipt(currentSource, "approval", "approval", "", "decision", "approval_required", today)
	receipt(revokedSource, "revoked", "historical", "", "decision", "deny", today)
	receipt(currentSource, "out-of-7", "older-than-7", "", "decision", "deny", today.AddDate(0, 0, -7))
	receipt(currentSource, "out-of-30", "older-than-30", "", "decision", "deny", today.AddDate(0, 0, -30))
	receipt(foreignSource, "foreign", "foreign", "", "decision", "deny", today)

	asset, err := f.repo.CreateAsset(ctx, f.ws.ID, "Fixture Asset", "Fixture System", "Security")
	must(err)
	check, err := f.repo.CreateCheck(ctx, f.ws.ID, f.owner.ID, store.CheckInput{
		AssetID: asset.ID, RequirementCode: "G03", OwnerTeam: "Security", Note: "Fixture check",
	})
	must(err)
	opSource, err := f.repo.CreateOperationsSource(ctx, f.ws.ID, f.owner.ID, store.OperationsSourceInput{
		Name: "Fixture event source", Kind: "security_events", OwnerTeam: "Security",
	}, sessionHash(f.ws.Slug))
	must(err)
	event := func(id string, receivedAt time.Time) {
		t.Helper()
		_, err := f.pool.Exec(ctx, `INSERT INTO plume.operations_security_events
			(workspace_id,source_id,event_id,digest,observed_at,category,rule,scope_key,severity,asset_id,check_id,metadata,created_at)
			VALUES($1,$2,$3,$4,$5,'runtime','fixture-rule','fixture','low',$6,$7,'{}',$8)`,
			f.ws.ID, opSource.ID, id, digest, today.AddDate(0, 0, -31), asset.ID, check.ID, receivedAt)
		must(err)
	}
	event("recent", today.Add(-time.Microsecond))
	event("older", today.AddDate(0, 0, -7))
	_, err = f.pool.Exec(ctx, `INSERT INTO plume.ai_endpoint_inventory
		(workspace_id,source_id,device_ref,observed_at,report_digest,report)
		VALUES($1,$2,$3,$4,$5,'{}'),($1,$2,$6,$7,$5,'{}')`,
		f.ws.ID, opSource.ID, strings.Repeat("e", 64), today, digest, strings.Repeat("f", 64), today.AddDate(0, 0, -31))
	must(err)
	retiredEndpoint, err := f.repo.CreateOperationsSource(ctx, f.ws.ID, f.owner.ID, store.OperationsSourceInput{
		Name: "Fixture retired endpoint", Kind: "security_events", OwnerTeam: "Security",
	}, sessionHash(f.ws.Slug+"-retired-source"))
	must(err)
	_, err = f.pool.Exec(ctx, `INSERT INTO plume.ai_endpoint_inventory
		(workspace_id,source_id,device_ref,observed_at,report_digest,report)
		VALUES($1,$2,$3,$4,$5,'{}')`, f.ws.ID, retiredEndpoint.ID, strings.Repeat("a", 64), today, digest)
	must(err)
	must(f.repo.RevokeOperationsSource(ctx, f.ws.ID, f.owner.ID, retiredEndpoint.ID))

	short := overview("?days=7")
	wanted := store.SecurityOverviewPeriodCounts{Allowed: 2, Denied: 2, OtherDecisions: 2, Events: 1}
	if short.WindowDays != 7 || short.Timezone != "UTC+08:00" || len(short.Trend) != 7 ||
		short.Counts.SecurityOverviewPeriodCounts != wanted || short.Trend[6].Day != today.Format(time.DateOnly) ||
		short.Trend[5].SecurityOverviewPeriodCounts != (store.SecurityOverviewPeriodCounts{Allowed: 1, Denied: 1, Events: 1}) ||
		short.Trend[6].SecurityOverviewPeriodCounts != (store.SecurityOverviewPeriodCounts{Allowed: 1, Denied: 1, OtherDecisions: 2}) {
		t.Fatalf("unexpected short dashboard trend %v, counts %+v", short.Trend, short.Counts)
	}
	if short.Counts.PendingClassification != 1 || short.Counts.Checks != 1 || short.Counts.VerifiedChecks != 0 ||
		short.Counts.AIApplications != 1 || short.Counts.AIModels != 0 || short.Counts.AITools != 1 || short.Counts.AIDocuments != 2 ||
		short.Counts.PublishedRevision != 1 || short.Counts.ActiveRuntimeSources != 1 || short.Counts.EndpointReports != 2 ||
		short.Counts.FreshEndpointReports != 1 {
		t.Fatalf("unexpected current coverage %+v", short.Counts)
	}

	long := overview("?days=30")
	wanted.Denied++
	wanted.Events++
	if long.WindowDays != 30 || len(long.Trend) != 30 || long.Counts.SecurityOverviewPeriodCounts != wanted ||
		long.Trend[0].Day != today.AddDate(0, 0, -29).Format(time.DateOnly) {
		t.Fatalf("unexpected 30-day dashboard trend %v, counts %+v", long.Trend, long.Counts)
	}
}

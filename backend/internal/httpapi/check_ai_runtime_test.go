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

func TestCheckAIRuntimeEvidenceAdoptionHTTP(t *testing.T) {
	f := newIdentityHTTPFixture(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	config := aisecurity.DefaultConfig()
	config.Applications = []aisecurity.Application{{ID: "support", Enabled: true}, {ID: "other", Enabled: true}}
	digest := aisecurity.ConfigDigest(config)
	publish := func(f identityHTTPFixture) {
		t.Helper()
		body, err := json.Marshal(config)
		must(err)
		_, err = f.pool.Exec(ctx, `INSERT INTO plume.ai_security_configurations(workspace_id,revision,configuration,updated_by,
			published_revision,published_configuration,published_digest,published_by,published_at) VALUES($1,1,$2,$3,1,$2,$4,$3,now())`,
			f.ws.ID, body, f.owner.ID, digest)
		must(err)
	}
	observedAt := time.Now().UTC().Truncate(time.Millisecond)
	const privateCode = "source-specific-note-do-not-copy"
	recordReceipt := func(f identityHTTPFixture, application string) int64 {
		t.Helper()
		token := fmt.Sprintf("%x", sha256.Sum256([]byte(f.ws.Slug+":"+application)))
		_, err := f.repo.CreateAISecurityRuntimeSource(ctx, f.ws.ID, f.owner.ID,
			store.AISecurityRuntimeSourceInput{Name: "Synthetic source", ApplicationID: application, CatalogDigest: digest}, token)
		must(err)
		out, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, aisecurity.AuditRecord{
			EventID: strings.Repeat("a", 32), RequestID: "synthetic-receipt-for-check", Stage: "completed", ObservedAt: observedAt,
			Decision: aisecurity.Decision{Outcome: "allow", Code: privateCode, CatalogVersion: config.Version, CatalogDigest: digest,
				RequestDigest: strings.Repeat("b", 64), Kind: "model", ApplicationID: application, PrincipalID: "test-subject"},
			Execution: aisecurity.Execution{Attempted: true, Outcome: "succeeded", HTTPStatus: 200},
		})
		must(err)
		return out.ID
	}
	publish(f)
	receipt := recordReceipt(f, "support")
	wrongApp := recordReceipt(f, "other")
	foreign := newIdentityHTTPFixture(t)
	publish(foreign)
	wrongWorkspace := recordReceipt(foreign, "support")

	asset, err := f.repo.CreateAsset(ctx, f.ws.ID, "Synthetic knowledge documents", "Pilot", "Support")
	must(err)
	activity, err := f.repo.CreateActivity(ctx, f.ws.ID, f.owner.ID, store.ActivityInput{
		AssetID: asset.ID, Name: "Support pilot", Kind: "ai", Purpose: "Scoped receipt verification",
	})
	must(err)
	check, err := f.repo.CreateCheck(ctx, f.ws.ID, f.owner.ID, store.CheckInput{
		AssetID: asset.ID, ActivityID: &activity.ID, RequirementCode: "X01", OwnerTeam: "Support", Note: "Synthetic acceptance",
	})
	must(err)
	base := "/api/v1/workspaces/" + f.ws.Slug
	checkURL := fmt.Sprintf("%s/checks/%d", base, check.ID)
	adopt := func(id int64, cookie *http.Cookie, status int) {
		t.Helper()
		result := identityHTTPRequest(t, f.handler, "POST", checkURL+"/ai-runtime-evidence",
			fmt.Sprintf(`{"receiptId":%d}`, id), cookie, "", status)
		if status == http.StatusNoContent && result.Body.Len() != 0 {
			t.Fatal("adoption exposed response content")
		}
	}
	adopt(0, f.cookie, http.StatusBadRequest)
	adopt(receipt, f.viewerCookie, http.StatusForbidden)
	adopt(receipt, f.cookie, http.StatusConflict)
	_, err = f.repo.SaveAIActivityApplication(ctx, f.ws.ID, f.owner.ID, activity.ID, store.AIActivityApplicationInput{
		ApplicationID: "support", CatalogDigest: digest, ExpectedActivityRevision: activity.Revision,
	})
	must(err)
	adopt(wrongApp, f.cookie, http.StatusNotFound)
	adopt(wrongWorkspace, f.cookie, http.StatusNotFound)
	receiptURL := func(id int64) string { return fmt.Sprintf("%s/ai-runtime-evidence/%d", checkURL, id) }
	identityHTTPRequest(t, f.handler, "GET", receiptURL(wrongApp), "", f.viewerCookie, "", http.StatusNotFound)
	identityHTTPRequest(t, f.handler, "GET", receiptURL(wrongWorkspace), "", f.viewerCookie, "", http.StatusNotFound)
	response := identityHTTPRequest(t, f.handler, "GET", receiptURL(receipt), "", f.viewerCookie, "", http.StatusOK)
	var exact store.AISecurityRuntimeEvent
	must(json.Unmarshal(response.Body.Bytes(), &exact))
	if exact.ID != receipt || !exact.Current || exact.ApplicationID != "support" || exact.CatalogDigest != digest {
		t.Fatalf("lookup lost its exact receipt or application boundary: %+v", exact)
	}
	retest := func(id int64, status int) {
		t.Helper()
		identityHTTPRequest(t, f.handler, "POST", checkURL+"/ai-runtime-evidence", fmt.Sprintf(`{"receiptId":%d,"kind":"retest"}`, id), f.cookie, "", status)
	}
	retest(receipt, http.StatusConflict)

	ref := fmt.Sprintf("runtime-receipt:%d", receipt)
	manual := store.EvidenceInput{
		Kind: "observation", SourceSystem: "  SCARLET-AI-RUNTIME-LINKED ", SourceRecord: ref, Summary: "Manual", ObservedAt: observedAt,
	}
	identityHTTPRequest(t, f.handler, "POST", checkURL+"/evidence", gatewayHTTPJSON(t, manual), f.cookie, "", http.StatusBadRequest)
	adopt(receipt, f.cookie, http.StatusNoContent)
	adopt(receipt, f.cookie, http.StatusNoContent)
	detail, err := f.repo.CheckDetail(ctx, f.ws.ID, f.owner.ID, check.ID)
	must(err)
	if detail.Status != "draft" || len(detail.Evidence) != 1 {
		t.Fatal("adoption was not idempotent or promoted the check", detail.Status, len(detail.Evidence))
	}
	evidence := detail.Evidence[0]
	if evidence.SourceSystem != "scarlet-ai-runtime-linked" || evidence.SourceRecord != ref || evidence.Kind != "observation" ||
		!evidence.ObservedAt.Equal(observedAt) || !strings.Contains(evidence.Summary, "succeeded") ||
		!strings.Contains(evidence.Summary, digest) ||
		strings.Contains(evidence.Summary, privateCode) || strings.Contains(evidence.Summary, "test-subject") {
		t.Fatal("unexpected adopted evidence", evidence)
	}

	config.Applications[0].Version = "next"
	newDigest := aisecurity.ConfigDigest(config)
	next, err := json.Marshal(config)
	must(err)
	_, err = f.pool.Exec(ctx, `UPDATE plume.ai_security_configurations SET published_revision=published_revision+1,
		published_configuration=$2,published_digest=$3 WHERE workspace_id=$1`, f.ws.ID, next, newDigest)
	must(err)
	adopt(receipt, f.cookie, http.StatusConflict)
	_, err = f.repo.SaveAIActivityApplication(ctx, f.ws.ID, f.owner.ID, activity.ID, store.AIActivityApplicationInput{
		ApplicationID: "support", CatalogDigest: newDigest, ExpectedActivityRevision: activity.Revision, ExpectedRevision: 1,
	})
	must(err)
	adopt(receipt, f.cookie, http.StatusNotFound)

	result := identityHTTPRequest(t, f.handler, "GET", fmt.Sprintf("%s/reports/compliance/export?activityId=%d&format=json", base, activity.ID),
		"", f.viewerCookie, "", http.StatusOK)
	var report store.ComplianceReport
	must(json.Unmarshal(result.Body.Bytes(), &report))
	if report.Scope.ActivityID != activity.ID || len(report.Checks) != 1 || len(report.Checks[0].Evidence) != 1 ||
		report.Checks[0].Evidence[0].SourceRecord != ref || report.Checks[0].Evidence[0].ID != evidence.ID {
		t.Fatal("adopted evidence missing from the activity report")
	}
	if refs := report.Checks[0].AIRuntimeReceipts; len(refs) != 1 || refs[0].ID != receipt || refs[0].CatalogDigest != digest ||
		refs[0].EvidenceID != evidence.ID || strings.Contains(result.Body.String(), privateCode) || strings.Contains(result.Body.String(), "test-subject") {
		t.Fatalf("report lost historical reference or included unnecessary source fields: %+v", refs)
	}
	reviewer, err := f.repo.FindUser(ctx, f.ws.Slug+"-viewer")
	must(err)
	_, err = f.pool.Exec(ctx, `UPDATE plume.memberships SET role='reviewer' WHERE workspace_id=$1 AND user_id=$2`, f.ws.ID, reviewer.ID)
	must(err)
	identityHTTPRequest(t, f.handler, "POST", checkURL+"/submit", "{}", f.cookie, "", http.StatusNoContent)
	detail, err = f.repo.CheckDetail(ctx, f.ws.ID, f.owner.ID, check.ID)
	must(err)
	if detail.Status != "in_review" || detail.CanReview {
		t.Fatal("adoption bypassed independent review", detail.Status)
	}
	review := func(decision string) {
		t.Helper()
		current, err := f.repo.CheckDetail(ctx, f.ws.ID, reviewer.ID, check.ID)
		must(err)
		if !current.CanReview {
			t.Fatal("reviewer cannot independently review")
		}
		identityHTTPRequest(t, f.handler, "POST", checkURL+"/review", fmt.Sprintf(`{"reviewRevision":%d,"decision":%q,"note":"Review observed evidence"}`, current.ReviewRevision, decision), f.viewerCookie, "", http.StatusNoContent)
	}
	review("changes")
	token := fmt.Sprintf("%x", sha256.Sum256([]byte(f.ws.Slug+":new-source")))
	_, err = f.repo.CreateAISecurityRuntimeSource(ctx, f.ws.ID, f.owner.ID,
		store.AISecurityRuntimeSourceInput{Name: "Current synthetic source", ApplicationID: "support", CatalogDigest: newDigest}, token)
	must(err)
	currentReceipt := func(eventKey string, observed time.Time, stage string, exec aisecurity.Execution) int64 {
		t.Helper()
		item, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, aisecurity.AuditRecord{
			EventID: strings.Repeat(eventKey, 32), RequestID: "synthetic-source-retest-" + eventKey, Stage: stage, ObservedAt: observed,
			Decision: aisecurity.Decision{Outcome: "allow", Code: "approved", CatalogVersion: config.Version, CatalogDigest: newDigest,
				RequestDigest: strings.Repeat(eventKey, 64), Kind: "model", ApplicationID: "support", PrincipalID: "test-subject"},
			Execution: exec,
		})
		must(err)
		return item.ID
	}
	databaseNow := func() time.Time {
		t.Helper()
		var ts time.Time
		must(f.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&ts))
		return ts
	}
	completed := aisecurity.Execution{Attempted: true, Outcome: "succeeded", HTTPStatus: 200}
	old := currentReceipt("c", databaseNow(), "completed", completed)
	retest(old, http.StatusConflict)
	manual = store.EvidenceInput{Kind: "remediation", SourceSystem: "Test changes", SourceRecord: "synthetic-fix", Summary: "Remediation recorded", ObservedAt: databaseNow()}
	identityHTTPRequest(t, f.handler, "POST", checkURL+"/evidence", gatewayHTTPJSON(t, manual), f.cookie, "", http.StatusNoContent)
	retest(old, http.StatusConflict)
	prepared := currentReceipt("d", databaseNow(), "prepared", aisecurity.Execution{Outcome: "not_attempted"})
	retest(prepared, http.StatusConflict)
	fresh := currentReceipt("e", databaseNow(), "completed", completed)
	retest(fresh, http.StatusNoContent)
	retest(fresh, http.StatusNoContent)
	detail, err = f.repo.CheckDetail(ctx, f.ws.ID, f.owner.ID, check.ID)
	must(err)
	if detail.Status != "needs_work" || !detail.CanSubmit || len(detail.Evidence) != 3 {
		t.Fatalf("retest must be idempotent and require a new independent review: %s/%d", detail.Status, len(detail.Evidence))
	}
	manual.SourceRecord = "second-synthetic-fix"
	manual.ObservedAt = databaseNow()
	identityHTTPRequest(t, f.handler, "POST", checkURL+"/evidence", gatewayHTTPJSON(t, manual), f.cookie, "", http.StatusNoContent)
	identityHTTPRequest(t, f.handler, "POST", checkURL+"/submit", "{}", f.cookie, "", http.StatusConflict)
	afterLastFix := currentReceipt("f", databaseNow(), "completed", completed)
	retest(afterLastFix, http.StatusNoContent)
	identityHTTPRequest(t, f.handler, "POST", checkURL+"/submit", "{}", f.cookie, "", http.StatusNoContent)
	review("verified")
	result = identityHTTPRequest(t, f.handler, "GET", fmt.Sprintf("%s/reports/compliance/export?activityId=%d&format=json", base, activity.ID),
		"", f.viewerCookie, "", http.StatusOK)
	must(json.Unmarshal(result.Body.Bytes(), &report))
	if refs := report.Checks[0].AIRuntimeReceipts; len(refs) != 3 || refs[0].ID != afterLastFix || refs[0].EvidenceKind != "retest" ||
		refs[1].ID != fresh || refs[2].ID != receipt || report.Checks[0].Check.Status != "verified" || report.Counts.Retests != 2 || report.Counts.Remediations != 2 {
		t.Fatalf("report omitted the original receipt, retest or separate review: %+v", report)
	}
}

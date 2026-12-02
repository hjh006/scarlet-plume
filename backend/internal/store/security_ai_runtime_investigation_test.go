package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestRuntimeReceiptInvestigationUsesExactPersistedAttempt(t *testing.T) {
	f, source, token, digest := runtimeOperationsFixture(t)
	ctx := t.Context()
	start := time.Now().Add(-time.Minute).UTC()
	sequence := 0
	attempt := strings.Repeat("9", 32)
	emit := func(token, stage, reference, requestDigest, attempt string, offset time.Duration) int64 {
		t.Helper()
		record := securityRuntimeAuditFixture(t, "app-a", digest)
		sequence++
		record.EventID = fmt.Sprintf("%032x", sequence)
		record.ObservedAt = start.Add(offset)
		record.Stage, record.RequestID, record.Decision.RequestDigest, record.AttemptID = stage, reference, requestDigest, attempt
		if stage != "completed" {
			record.Execution = aisecurity.Execution{Outcome: "not_attempted"}
		}
		out, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, record)
		if err != nil {
			t.Fatal(err)
		}
		return out.ID
	}
	const reference = "shared-request-reference"
	requestDigest := strings.Repeat("d", 64)
	decision := emit(token, "decision", reference, requestDigest, attempt, 0)
	// Receipt arrival can be out of order. The timeline uses source observations.
	completed := emit(token, "completed", reference, requestDigest, attempt, 2*time.Second)
	prepared := emit(token, "prepared", reference, requestDigest, attempt, time.Second)
	otherAttempt := emit(token, "completed", reference, requestDigest, strings.Repeat("8", 32), 3*time.Second)
	legacy := emit(token, "completed", reference, requestDigest, "", 4*time.Second)
	emit(token, "completed", reference, strings.Repeat("e", 64), attempt, 5*time.Second)
	emit(token, "completed", "unrelated-reference", requestDigest, attempt, 6*time.Second)
	otherToken := fmt.Sprintf("%x", sha256.Sum256([]byte(token+"/other")))
	if _, err := f.repo.CreateAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, AISecurityRuntimeSourceInput{Name: "Other source", ApplicationID: "app-a", CatalogDigest: digest}, otherToken); err != nil {
		t.Fatal(err)
	}
	emit(otherToken, "completed", reference, requestDigest, attempt, 7*time.Second)
	viewer := gatewayTestMember(t, f, "viewer")
	got, err := f.repo.AISecurityRuntimeInvestigation(ctx, f.ws.ID, viewer, completed, "app-a", digest)
	if err != nil || got.ReceiptID != completed || got.Truncated || got.Legacy || !got.Request.Current ||
		got.Request.Status != "reported_succeeded" || got.Request.AttemptID != attempt || len(got.Events) != 3 ||
		!slices.Equal(got.Request.EventIDs, []int64{decision, prepared, completed}) {
		t.Fatal("exact request lookup failed", got, err)
	}
	got, err = f.repo.AISecurityRuntimeInvestigation(ctx, f.ws.ID, viewer, otherAttempt, "", "")
	if err != nil || got.Request.Status != "incomplete" || !slices.Equal(got.Request.MissingStages, []string{"decision", "prepared"}) {
		t.Fatal("missing phases were not preserved", got, err)
	}
	got, err = f.repo.AISecurityRuntimeInvestigation(ctx, f.ws.ID, viewer, legacy, "", "")
	if err != nil || !got.Legacy || !slices.Equal(got.Request.EventIDs, []int64{legacy}) {
		t.Fatal("legacy attempt joined modern receipts", got, err)
	}
	for _, scope := range [][2]string{{"another-app", digest}, {"app-a", strings.Repeat("a", 64)}} {
		if _, err = f.repo.AISecurityRuntimeInvestigation(ctx, f.ws.ID, viewer, completed, scope[0], scope[1]); !errors.Is(err, ErrNotFound) {
			t.Fatal("receipt escaped application or catalog scope", scope, err)
		}
	}
	otherWorkspace := assessmentSourceTestStore(t)
	if _, err = f.repo.AISecurityRuntimeInvestigation(ctx, otherWorkspace.ws.ID, otherWorkspace.user.ID, completed, "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatal("receipt escaped workspace", err)
	}
	for i := 0; i < runtimeInvestigationEventLimit; i++ {
		emit(token, "completed", reference, requestDigest, attempt, 2*time.Second)
	}
	if err = f.repo.RevokeAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	got, err = f.repo.AISecurityRuntimeInvestigation(ctx, f.ws.ID, viewer, completed, "app-a", digest)
	if err != nil || !got.Truncated || got.Request.Current || len(got.Events) != runtimeInvestigationEventLimit || !slices.Contains(got.Request.EventIDs, completed) {
		t.Fatal("truncated historical chain lost anchor or exceeded limit", got, err)
	}
}

package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func runtimeOperationsFixture(t *testing.T) (assessmentSourceFixture, AISecurityRuntimeSource, string, string) {
	t.Helper()
	f := assessmentSourceTestStore(t)
	c := aisecurity.DefaultConfig()
	c.Applications = []aisecurity.Application{{ID: "app-a", Enabled: true}}
	digest := aisecurity.ConfigDigest(c)
	body, _ := json.Marshal(c)
	if _, err := f.pool.Exec(t.Context(), `INSERT INTO plume.ai_security_configurations(workspace_id,revision,configuration,updated_by,published_revision,published_configuration,published_digest,published_by,published_at) VALUES($1,1,$2,$3,1,$2,$4,$3,now())`, f.ws.ID, body, f.user.ID, digest); err != nil {
		t.Fatal(err)
	}
	token := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("source/%d", f.ws.ID))))
	source, err := f.repo.CreateAISecurityRuntimeSource(t.Context(), f.ws.ID, f.user.ID, AISecurityRuntimeSourceInput{Name: "Synthetic runtime", ApplicationID: "app-a", CatalogDigest: digest}, token)
	if err != nil || source.TokenVersion != 1 {
		t.Fatal(source, err)
	}
	return f, source, token, digest
}

func TestRuntimeReceiptKeysetPagesFiltersAndRotationPreserveHistory(t *testing.T) {
	f, source, token, digest := runtimeOperationsFixture(t)
	ctx := t.Context()
	for i := 1; i <= 7; i++ {
		r := securityRuntimeAuditFixture(t, "app-a", digest)
		r.EventID = fmt.Sprintf("%032x", i)
		if i%2 == 0 {
			r.Decision.Kind = "rag"
		}
		if _, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, r); err != nil {
			t.Fatal(err)
		}
	}
	q := AISecurityRuntimeEvidenceQuery{Limit: 2, SourceID: source.ID, Kind: "model", Outcome: "allow"}
	first, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q)
	if err != nil || len(first.Events) != 2 || !first.HasMore || first.NextCursor == "" || first.Events[0].ID <= first.Events[1].ID {
		t.Fatal("first page", first, err)
	}
	q.Before = first.NextCursor
	second, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q)
	if err != nil || len(second.Events) != 2 || second.HasMore || second.NextCursor != "" || second.Events[0].ID >= first.Events[1].ID {
		t.Fatal("second page", second, err)
	}
	q.Kind = "rag"
	if _, err = f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q); !errors.Is(err, ErrInvalid) {
		t.Fatal("filter cursor escaped", err)
	}
	other := assessmentSourceTestStore(t)
	q.Kind = "model"
	if _, err = f.repo.AISecurityRuntimeEvidencePage(ctx, other.ws.ID, other.user.ID, q); !errors.Is(err, ErrInvalid) {
		t.Fatal("workspace cursor escaped", err)
	}
	viewer := gatewayTestMember(t, f, "viewer")
	if _, err = f.repo.RotateAISecurityRuntimeSource(ctx, f.ws.ID, viewer, source.ID, 1, strings.Repeat("e", 64)); !errors.Is(err, ErrForbidden) {
		t.Fatal("viewer rotated credentials", err)
	}
	rotated, err := f.repo.RotateAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, source.ID, 1, strings.Repeat("e", 64))
	if err != nil || rotated.TokenVersion != 2 || rotated.ID != source.ID || rotated.ReceiptCount != 7 {
		t.Fatal("rotation", rotated, err)
	}
	if _, err = f.repo.RotateAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, source.ID, 1, strings.Repeat("f", 64)); !errors.Is(err, ErrConflict) {
		t.Fatal("stale CAS accepted", err)
	}
	r := securityRuntimeAuditFixture(t, "app-a", digest)
	if _, err = f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, r); !errors.Is(err, ErrAutomationUnauthorized) {
		t.Fatal("old credential accepted after rotation", err)
	}
	if _, err = f.repo.ReceiveAISecurityRuntimeEvent(ctx, strings.Repeat("e", 64), r); err != nil {
		t.Fatal("new credential rejected", err)
	}
	view, err := f.repo.AISecurityRuntimeEvidence(ctx, f.ws.ID, f.user.ID)
	if err != nil || len(view.Events) != 8 || view.Sources[0].TokenVersion != 2 {
		t.Fatal("rotation lost history", err)
	}
	if err = f.repo.RevokeAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.repo.RotateAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, source.ID, 2, strings.Repeat("f", 64)); !errors.Is(err, ErrConflict) {
		t.Fatal("revoked credential resurrected", err)
	}
	if _, err = f.repo.ReceiveAISecurityRuntimeEvent(ctx, strings.Repeat("e", 64), r); !errors.Is(err, ErrAutomationUnauthorized) {
		t.Fatal("revoked rotated credential accepted", err)
	}
}

func TestRuntimeReceiptApplicationAndCatalogScope(t *testing.T) {
	f, historical, historicalToken, historicalDigest := runtimeOperationsFixture(t)
	ctx := t.Context()
	other, foreign, foreignToken, foreignDigest := runtimeOperationsFixture(t)
	receive := func(source AISecurityRuntimeSource, token string, eventID int) {
		t.Helper()
		record := securityRuntimeAuditFixture(t, source.ApplicationID, source.CatalogDigest)
		record.EventID = fmt.Sprintf("%032x", eventID)
		if _, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, record); err != nil {
			t.Fatal(err)
		}
	}
	receive(historical, historicalToken, 1)
	receive(historical, historicalToken, 2)
	receive(foreign, foreignToken, 1)

	config := aisecurity.DefaultConfig()
	config.Applications = []aisecurity.Application{{ID: "app-a", Enabled: true}, {ID: "app-ab", Enabled: true}}
	currentDigest := aisecurity.ConfigDigest(config)
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE plume.ai_security_configurations
		SET revision=2,configuration=$2,published_revision=2,published_configuration=$2,published_digest=$3
		WHERE workspace_id=$1`, f.ws.ID, body, currentDigest); err != nil {
		t.Fatal(err)
	}
	create := func(applicationID, token string) AISecurityRuntimeSource {
		t.Helper()
		source, err := f.repo.CreateAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, AISecurityRuntimeSourceInput{
			Name: "Synthetic " + applicationID, ApplicationID: applicationID, CatalogDigest: currentDigest,
		}, token)
		if err != nil {
			t.Fatal(err)
		}
		receive(source, token, 1)
		return source
	}
	current := create("app-a", strings.Repeat("b", 64))
	differentApp := create("app-ab", strings.Repeat("c", 64))

	q := AISecurityRuntimeEvidenceQuery{Limit: 10, ApplicationID: "app-a"}
	page, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q)
	if err != nil || len(page.Sources) != 2 || page.Sources[0].ID != current.ID ||
		page.Sources[1].ID != historical.ID || len(page.Events) != 3 || page.Events[0].SourceID != current.ID {
		t.Fatal("exact app scope", page, err)
	}
	q.CatalogDigest, q.Limit = historicalDigest, 1
	page, err = f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q)
	if err != nil || len(page.Sources) != 1 || page.Sources[0].ID != historical.ID || page.Sources[0].Current ||
		len(page.Events) != 1 || page.Events[0].SourceID != historical.ID || page.Events[0].Current ||
		!page.HasMore || page.NextCursor == "" {
		t.Fatal("historical catalog scope", page, err)
	}
	q.Before = page.NextCursor
	second, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q)
	if err != nil || len(second.Events) != 1 || second.Events[0].SourceID != historical.ID ||
		second.Events[0].ID >= page.Events[0].ID || second.HasMore {
		t.Fatal("scoped continuation", second, err)
	}
	if _, err := f.repo.AISecurityRuntimeEvidencePage(ctx, other.ws.ID, other.user.ID, q); !errors.Is(err, ErrInvalid) {
		t.Fatal("cross-workspace cursor accepted", err)
	}
	for _, changed := range []AISecurityRuntimeEvidenceQuery{
		{Limit: 1, Before: q.Before, ApplicationID: "app-a"},
		{Limit: 1, Before: q.Before, ApplicationID: "app-ab", CatalogDigest: historicalDigest},
		{Limit: 1, Before: q.Before, ApplicationID: "app-a", CatalogDigest: currentDigest},
		{Limit: 1, Before: q.Before},
		{Limit: 1, CatalogDigest: historicalDigest},
	} {
		if _, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, changed); !errors.Is(err, ErrInvalid) {
			t.Fatal("unexpected acceptance", changed, err)
		}
	}
	legacy := AISecurityRuntimeEvidenceQuery{
		Limit: 1, Before: aiOperationsNext(page.Events[0].ID, aiOperationsScope("runtime-evidence", f.ws.ID, int64(0), "", "")),
	}
	if _, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, legacy); err != nil {
		t.Fatal("legacy scope fingerprint changed", err)
	}
	q.Before = ""
	for _, sourceID := range []int64{current.ID, differentApp.ID, foreign.ID} {
		q.SourceID = sourceID
		if _, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q); !errors.Is(err, ErrNotFound) {
			t.Fatal("unmatched source found", sourceID, err)
		}
	}
	q.SourceID, q.CatalogDigest = 0, foreignDigest
	q.ApplicationID = "unknown-app"
	empty, err := f.repo.AISecurityRuntimeEvidencePage(ctx, f.ws.ID, f.user.ID, q)
	if err != nil || len(empty.Sources) != 0 || len(empty.Events) != 0 || len(empty.Requests) != 0 || empty.HasMore {
		t.Fatal("unmatched filter fell back to unfiltered data", empty, err)
	}
}

func TestRuntimeSourceRotationConcurrentCAS(t *testing.T) {
	f, source, _, _ := runtimeOperationsFixture(t)
	var wg sync.WaitGroup
	errorsOut := make(chan error, 2)
	for _, hash := range []string{strings.Repeat("b", 64), strings.Repeat("c", 64)} {
		wg.Go(func() {
			_, err := f.repo.RotateAISecurityRuntimeSource(t.Context(), f.ws.ID, f.user.ID, source.ID, 1, hash)
			errorsOut <- err
		})
	}
	wg.Wait()
	close(errorsOut)
	ok, conflicts := 0, 0
	for err := range errorsOut {
		if err == nil {
			ok++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if ok != 1 || conflicts != 1 {
		t.Fatal("concurrent rotation escaped CAS", ok, conflicts)
	}
}

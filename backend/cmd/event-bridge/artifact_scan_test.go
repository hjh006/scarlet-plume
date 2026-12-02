package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/httpapi"
	"github.com/hjh006/scarlet-plume/backend/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func artifactScanFixture(kind string, observed time.Time) artifactScanReport {
	class := "sensitive_data"
	if kind == "model_weights" {
		class = "unsafe_serialization"
	}
	return artifactScanReport{
		Version: artifactScanVersion, Kind: kind, ScannerID: "private-vendor-1",
		ReportID: "private-report-1", SHA256: strings.Repeat("c", 64), ObservedAt: observed,
		Findings: []artifactScanFinding{{RuleID: "private-vendor-rule", Class: class, Severity: "high", Count: 2}},
	}
}

func TestArtifactScanProjectsPinnedFindingMetadata(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, test := range []struct{ kind, category string }{{"model_weights", "config"}, {"dataset", "custom"}} {
		t.Run(test.kind, func(t *testing.T) {
			report := artifactScanFixture(test.kind, now)
			raw, _ := json.Marshal(report)
			pin := artifactScanPin{Kind: test.kind, SHA256: report.SHA256, ScannerID: report.ScannerID}
			events, err := projectArtifactScan(raw, pin, 25, now)
			if err != nil || len(events) != 1 {
				t.Fatalf("projection: %+v %v", events, err)
			}
			event := events[0]
			if event.Category != test.category || event.Severity != "high" || event.Outcome != "observed" ||
				event.Count != 2 || event.AssetID != 25 || event.Service != "sha256:"+pin.SHA256 ||
				event.ObservedAt != now || !strings.HasPrefix(event.Rule, "ai-scan:"+test.kind+":") || event.DataContext != nil {
				t.Fatalf("invalid scope: %+v", event)
			}
			wire, _ := json.Marshal(event)
			if strings.Contains(string(wire), "private-") {
				t.Fatal("original source IDs escaped the projector", string(wire))
			}
			replay, err := projectArtifactScan(raw, pin, 25, now.Add(time.Second))
			if err != nil || len(replay) != 1 || event != replay[0] {
				t.Fatal("replay changed an event", replay, err)
			}
			report.ReportID = "next-report"
			newRaw, _ := json.Marshal(report)
			retest, err := projectArtifactScan(newRaw, pin, 25, now)
			if err != nil || len(retest) != 1 || retest[0].EventID == event.EventID || retest[0].Rule != event.Rule {
				t.Fatal("new report linked to an incorrect scope", retest, err)
			}
			report.Findings = []artifactScanFinding{}
			cleanRaw, _ := json.Marshal(report)
			clean, err := projectArtifactScan(cleanRaw, pin, 25, now)
			if err != nil || len(clean) != 0 {
				t.Fatal("empty report produced a signal or a clearance", clean, err)
			}
		})
	}
}

func TestArtifactScanRejectsMismatchedAndUnboundedReports(t *testing.T) {
	now := time.Now()
	report := artifactScanFixture("dataset", now)
	raw, _ := json.Marshal(report)
	pin := artifactScanPin{Kind: report.Kind, SHA256: report.SHA256, ScannerID: report.ScannerID}
	for _, other := range []artifactScanPin{
		{Kind: "model_weights", SHA256: pin.SHA256, ScannerID: pin.ScannerID},
		{Kind: pin.Kind, SHA256: strings.Repeat("d", 64), ScannerID: pin.ScannerID},
		{Kind: pin.Kind, SHA256: pin.SHA256, ScannerID: "unexpected"},
		{Kind: pin.Kind, ScannerID: pin.ScannerID},
	} {
		if _, err := projectArtifactScan(raw, other, 0, now); err == nil {
			t.Fatal("unbound scanner, artifact kind or digest accepted")
		}
	}
	report.Findings = make([]artifactScanFinding, artifactScanMaxFindings+1)
	for i := range report.Findings {
		report.Findings[i] = artifactScanFinding{RuleID: fmt.Sprintf("rule-%d", i), Class: "sensitive_data", Severity: "high", Count: 1}
	}
	tooMany, _ := json.Marshal(report)
	base := string(raw)
	for name, body := range map[string]string{
		"too many":           string(tooMany),
		"too large":          base + strings.Repeat(" ", artifactScanMaxBytes),
		"wrong class":        strings.Replace(base, "sensitive_data", "unsafe_serialization", 1),
		"unexpected field":   strings.Replace(base, `"count":2`, `"path":"/private/data","count":2`, 1),
		"alternate outcome":  strings.Replace(base, `"count":2`, `"outcome":"cleared","count":2`, 1),
		"duplicate rule":     strings.Replace(base, `"ruleId"`, `"RuleId":"different","ruleId"`, 1),
		"duplicate field":    strings.Replace(base, `"artifactSha256"`, `"artifactSha256":"other","artifactSha256"`, 1),
		"ambiguous scanner":  strings.Replace(base, `"scannerId"`, `"ſcannerId":"other","scannerId"`, 1),
		"missing findings":   strings.Split(base, `,"findings"`)[0] + "}",
		"additional report":  base + "{}",
		"no positive counts": strings.Replace(base, `"count":2`, `"count":0`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := projectArtifactScan([]byte(body), pin, 0, now); err == nil {
				t.Fatal("invalid artifact report projected a finding")
			}
		})
	}
	if _, err := projectArtifactScan(raw, pin, 0, now.Add(8*24*time.Hour)); err == nil {
		t.Fatal("stale report accepted")
	}
}

func TestArtifactScanFindingsUseAuthenticatedOperationsEvidence(t *testing.T) {
	dsn := os.Getenv("PLUME_STORE_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	repo := store.New(pool)
	if err := repo.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	slug := fmt.Sprintf("ai-artifact-scan-%d", time.Now().UnixNano())
	if err := repo.Bootstrap(ctx, slug, "unused", slug, "Scanner fixture"); err != nil {
		t.Fatal(err)
	}
	owner, err := repo.FindUser(ctx, slug)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := repo.Membership(ctx, owner.ID, slug)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = pool.Exec(ctx, `DELETE FROM plume.workspaces WHERE id=$1`, ws.ID)
		_, _ = pool.Exec(ctx, `DELETE FROM plume.users WHERE id=$1`, owner.ID)
	})
	material := sha256.Sum256([]byte("synthetic-test-artifact-source:" + slug))
	token := "spr_" + base64.RawURLEncoding.EncodeToString(material[:])
	digest := sha256.Sum256([]byte(token))
	tokenDigest := hex.EncodeToString(digest[:])
	if _, err := repo.CreateOperationsSource(ctx, ws.ID, owner.ID, store.OperationsSourceInput{
		Name: "Approved scanner", Kind: "security_events", OwnerTeam: "AI Safety",
	}, tokenDigest); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	report := artifactScanFixture("model_weights", now)
	pin := artifactScanPin{Kind: report.Kind, SHA256: report.SHA256, ScannerID: report.ScannerID}
	raw, _ := json.Marshal(report)
	projected, err := projectArtifactScan(raw, pin, 0, now)
	if err != nil || len(projected) != 1 {
		t.Fatal(projected, err)
	}
	event := projected[0]
	server := httptest.NewServer(httpapi.New(repo, "https://test.invalid", false))
	defer server.Close()
	post := func(input store.SecurityEventInput, credential string) error {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return deliverSecurityEvent(server.Client(), server.URL+"/api/v1/operations/security-events", credential, body)
	}
	if err := post(event, "spr_"+strings.Repeat("A", 43)); err == nil {
		t.Fatal("unregistered source submitted a finding", err)
	}
	if err := post(event, token); err != nil {
		t.Fatal(err)
	}
	if err := post(event, token); err != nil {
		t.Fatal("idempotent replay failed", err)
	}
	accepted, err := repo.ListOperationsSecurityEvents(ctx, ws.ID, owner.ID)
	if err != nil || len(accepted) != 1 || accepted[0].CheckID < 1 || accepted[0].CheckStatus != "draft" || accepted[0].Service != event.Service {
		t.Fatalf("finding did not create deduplicated scoped evidence: %+v %v", accepted, err)
	}
	event.Count++
	if err := post(event, token); err == nil {
		t.Fatal("changed results accepted under the same event ID", err)
	}
}

package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
	"github.com/jackc/pgx/v5"
)

func TestGatewayResponseBindsActualTaskCredentialAndReport(t *testing.T) {
	f, input := gatewayTestSetup(t, 1_000_000, 10000, 1_000_000)
	ctx := t.Context()
	catalog := aisecurity.DefaultConfig()
	catalog.Applications = []aisecurity.Application{{
		ID: input.ApplicationID, Enabled: true, PrincipalIDs: []string{input.PrincipalID},
		ModelIDs: []string{input.ModelID}, ToolIDs: []string{"tool"},
	}}
	catalog.Principals = []aisecurity.Principal{{
		ID: input.PrincipalID, Enabled: true, ApplicationIDs: []string{input.ApplicationID},
	}}
	catalog.Models = []aisecurity.Model{{
		ID: input.ModelID, Enabled: true, EndpointRef: "model", Provider: "openai", Region: "us-east-1",
		ResponseFormat: "openai_chat", AllowedApplicationIDs: []string{input.ApplicationID},
	}}
	catalog.Tools = []aisecurity.Tool{{
		ID: "tool", Enabled: true, EndpointRef: "tool", AllowedApplicationIDs: []string{input.ApplicationID},
		AllowedPrincipalIDs: []string{input.PrincipalID}, Actions: []string{"close"}, Targets: []string{"ticket-17"},
	}}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	input.CatalogDigest = aisecurity.ConfigDigest(catalog)
	if _, err = f.pool.Exec(ctx, `INSERT INTO plume.ai_security_configurations(workspace_id,revision,configuration,updated_by,published_revision,published_configuration,published_digest,published_by,published_at)
		VALUES($1,1,$2,$3,1,$2,$4,$3,now())`, f.ws.ID, raw, f.user.ID, input.CatalogDigest); err != nil {
		t.Fatal(err)
	}
	config := gatewayTestConfig(1_000_000, 10000, 1_000_000)
	config.CatalogDigest = input.CatalogDigest
	if _, err = f.repo.SaveGatewayConfig(ctx, f.ws.ID, f.user.ID, 1, config); err != nil {
		t.Fatal(err)
	}
	createSource := func(name string) string {
		token := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("response/%d/%s", f.ws.ID, name))))
		if _, err := f.repo.CreateAISecurityRuntimeSource(ctx, f.ws.ID, f.user.ID, AISecurityRuntimeSourceInput{
			Name: name, ApplicationID: input.ApplicationID, CatalogDigest: input.CatalogDigest,
		}, token); err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := createSource("Execution receipt")
	task, err := f.repo.CreateGatewayTask(ctx, f.ws.ID, f.user.ID, taskTestInput(t, f, input))
	if err != nil {
		t.Fatal(err)
	}
	fact := taskTestFact(t, f, task, input, "response-task-step")
	admission := taskTestAuthorize(t, f, input, fact)
	in := input
	in.TaskContext, in.RequestID, in.RequestDigest = fact.TaskContext, fact.TaskStepID, fact.TaskStepDigest
	settlement := taskTestSettlement(t, f, in, admission, true, "succeeded")
	receipt := settlement.Audit
	receipt.EventID, receipt.AttemptID = fmt.Sprintf("%032x", 33), fmt.Sprintf("%032x", 34)
	receipt.Decision.Code, receipt.Decision.CatalogVersion, receipt.Execution.HTTPStatus = "allowed", catalog.Version, 200
	if err = f.repo.SettleGateway(ctx, settlement); err != nil {
		t.Fatal(err)
	}
	event, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, token, *receipt)
	if err != nil {
		t.Fatal(err)
	}
	viewer := gatewayTestMember(t, f, "viewer")
	audit, err := f.repo.GatewayAudit(ctx, f.ws.ID, viewer, 0, 100)
	if err != nil || !audit.Valid {
		t.Fatal("audit page unavailable", err)
	}
	var seq int64
	for _, item := range audit.Items {
		if item.Action != "gateway.call_reserved" && item.Action != "gateway.call_settled" {
			continue
		}
		out, err := f.repo.GatewayAuditResponseTarget(ctx, f.ws.ID, viewer, item.Sequence)
		if err != nil || out.Task == nil || out.Task.ID != task.ID || out.Credential == nil ||
			out.Credential.ID != admission.CredentialID || out.PrincipalID != input.PrincipalID || out.AuditSequence != item.Sequence {
			t.Fatal("audit did not bind exact task and credential", out, err)
		}
		if item.Action == "gateway.call_settled" {
			seq = item.Sequence
			if out.ExecutionStatus != "succeeded" {
				t.Fatal("settled evidence lost execution outcome", out)
			}
		}
	}
	if seq == 0 {
		t.Fatal("settlement audit missing")
	}
	if _, err = f.repo.GatewayAuditResponseTarget(ctx, f.ws.ID, viewer, 1); !errors.Is(err, ErrNotFound) {
		t.Fatal("configuration audit became an executable target", err)
	}
	if _, err = f.repo.GatewayAuditResponseTarget(ctx, f.ws.ID, 0, seq); !errors.Is(err, ErrNotFound) {
		t.Fatal("non-member read the target", err)
	}
	investigation, err := f.repo.AISecurityRuntimeInvestigation(ctx, f.ws.ID, viewer, event.ID, input.ApplicationID, input.CatalogDigest)
	if err != nil || investigation.ResponseTarget == nil || investigation.ResponseTarget.Task == nil ||
		investigation.ResponseTarget.Task.ID != task.ID || investigation.ResponseTarget.Credential == nil ||
		investigation.ResponseTarget.Credential.ID != admission.CredentialID {
		t.Fatal("exact receipt did not resolve its independently recorded gateway execution", investigation, err)
	}
	forged := *receipt
	forged.Decision.Code = "unrelated_source_claim"
	forgedReceipt, err := f.repo.ReceiveAISecurityRuntimeEvent(ctx, createSource("Independent source"), forged)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.repo.AISecurityRuntimeInvestigation(ctx, f.ws.ID, viewer, forgedReceipt.ID, input.ApplicationID, input.CatalogDigest); err != nil || out.ResponseTarget != nil {
		t.Fatal("same event ID with different content produced a response target", out, err)
	}
	stop := GatewayTaskStatusInput{ExpectedRevision: investigation.ResponseTarget.Task.Revision, Status: "cancelled", Reason: "Incident response"}
	if _, err = f.repo.SetGatewayTaskStatus(ctx, f.ws.ID, viewer, task.ID, stop); !errors.Is(err, ErrForbidden) {
		t.Fatal("viewer stopped a task", err)
	}
	stop.ExpectedRevision++
	if _, err = f.repo.SetGatewayTaskStatus(ctx, f.ws.ID, f.user.ID, task.ID, stop); !errors.Is(err, ErrConflict) {
		t.Fatal("different revision stopped a task", err)
	}
	stop.ExpectedRevision--
	if _, err = f.repo.SetGatewayTaskStatus(ctx, f.ws.ID, f.user.ID, task.ID, stop); err != nil {
		t.Fatal(err)
	}
	if _, err = f.repo.CheckGatewayTask(ctx, fact); !errors.Is(err, ErrForbidden) {
		t.Fatal("stopped task still authorized work", err)
	}
	if err = f.repo.RevokeGatewayCredential(ctx, f.ws.ID, viewer, admission.CredentialID); !errors.Is(err, ErrForbidden) {
		t.Fatal("viewer revoked a credential", err)
	}
	if err = f.repo.RevokeGatewayCredential(ctx, f.ws.ID, f.user.ID, admission.CredentialID); err != nil {
		t.Fatal(err)
	}
	readback, err := f.repo.GatewayAuditResponseTarget(ctx, f.ws.ID, viewer, seq)
	if err != nil || readback.Task == nil || readback.Task.Status != "cancelled" ||
		readback.Credential == nil || readback.Credential.RevokedAt == nil || readback.Credential.Enabled {
		t.Fatal("actual controls were not visible in the readback", readback, err)
	}
	report := ComplianceReport{
		Scope: ReportScope{Activity: &Activity{Kind: "ai"}},
		Checks: []ReportCheck{{Evidence: []Evidence{
			{SourceSystem: aiRuntimeEvidenceSource, SourceRecord: fmt.Sprintf("runtime-receipt:%d", event.ID)},
			{SourceSystem: aiRuntimeEvidenceSource, SourceRecord: fmt.Sprintf("runtime-receipt:%d", forgedReceipt.ID)},
		}}},
	}
	err = pgx.BeginTxFunc(ctx, f.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return readReportAIRuntimeEvidence(ctx, tx, f.ws.ID, &report)
	})
	refs := report.Checks[0].AIRuntimeReceipts
	if err != nil || len(refs) != 2 || refs[0].ID != forgedReceipt.ID || refs[0].StoppedGatewayTaskID != "" ||
		refs[0].GatewayCredentialID != 0 || refs[1].ID != event.ID || refs[1].StoppedGatewayTaskID != task.ID ||
		refs[1].GatewayCredentialID != admission.CredentialID {
		t.Fatal("activity report failed to preserve the exact adopted execution and control state", refs, err)
	}
}

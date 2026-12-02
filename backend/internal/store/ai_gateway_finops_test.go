package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestGatewayFinOpsSeparatesUsageQuoteAndInvoice(t *testing.T) {
	f, req := gatewayTestSetup(t, 100, 100, 10_000)
	ctx := t.Context()
	grant, err := f.repo.AuthorizeGateway(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	get := func(requestID string) GatewayFinOpsCall {
		t.Helper()
		page, err := f.repo.GatewayFinOps(ctx, f.ws.ID, f.user.ID, requestID, "")
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("query: %+v %v", page, err)
		}
		return page.Items[0]
	}
	if call := get(req.RequestID); call.ProviderUsage != nil || call.Attempted != nil || call.Invoice != nil || call.ChargedQuoteMicros != nil {
		t.Fatalf("unresolved call fabricated evidence: %+v", call)
	}
	amount := int64(8)
	bill := GatewayInvoiceInput{StatementRef: "bill-42", LineRef: "line-7", Currency: "usd",
		AmountMicros: &amount, DocumentSHA256: strings.Repeat("d", 64), ProviderResponseID: "provider-42"}
	record := func(actor int64, reservation string, bill GatewayInvoiceInput) error {
		return f.repo.RecordGatewayInvoice(ctx, f.ws.ID, actor, reservation, bill)
	}
	if err := record(f.user.ID, grant.ReservationID, bill); !errors.Is(err, ErrConflict) {
		t.Fatal("invoice attached before attempted receipt", err)
	}
	terminal := gatewayTestSettlement(req, grant, true, "succeeded")
	terminal.Audit.Execution.HTTPStatus = 200
	terminal.Audit.ProviderUsage = &aisecurity.GatewayProviderUsage{Source: aisecurity.GatewayUsageFixedBifrost,
		InputTokens: 2, OutputTokens: 3, TotalTokens: 10, ResponseIDHash: aisecurity.GatewayProviderResponseIDHash("provider-42")}
	if err := f.repo.SettleGateway(ctx, terminal); !errors.Is(err, ErrInvalid) {
		t.Fatal("malformed reported usage accepted", err)
	}
	terminal.Audit.ProviderUsage.TotalTokens = 5
	if err := f.repo.SettleGateway(ctx, terminal); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.SettleGateway(ctx, terminal); err != nil {
		t.Fatal("runtime receipt retry was not idempotent", err)
	}
	actor := gatewayTestMember(t, f, "operator")
	if _, err := f.repo.GatewayFinOps(ctx, f.ws.ID, actor, req.RequestID, ""); !errors.Is(err, ErrForbidden) {
		t.Fatal("operator read invoice page", err)
	}
	if err := record(actor, grant.ReservationID, bill); !errors.Is(err, ErrForbidden) {
		t.Fatal("operator recorded invoice", err)
	}
	wrong := bill
	wrong.ProviderResponseID = "different"
	if err := record(f.user.ID, grant.ReservationID, wrong); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong response ID accepted", err)
	}
	if err := record(f.user.ID, grant.ReservationID, bill); err != nil {
		t.Fatal(err)
	}
	if err := record(f.user.ID, grant.ReservationID, bill); err != nil {
		t.Fatal("identical invoice retry failed", err)
	}
	if call := get(req.RequestID); call.ProviderUsage == nil || call.ProviderUsage.TotalTokens != 5 ||
		call.ChargedQuoteMicros == nil || *call.ChargedQuoteMicros != 10 || call.UsagePriceEstimateMicros == nil ||
		*call.UsagePriceEstimateMicros != 5 || call.Invoice == nil || call.Invoice.MatchBasis != "provider_response_id" ||
		call.Invoice.AmountMicros != 8 || call.Reconciliation != "amount_difference" ||
		call.InvoiceDeltaMicros == nil || *call.InvoiceDeltaMicros != 3 {
		t.Fatalf("cost bases or delta were conflated: %+v", call)
	}
	changed := bill
	otherAmount := int64(9)
	changed.AmountMicros = &otherAmount
	if err := record(f.user.ID, grant.ReservationID, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("invoice retry overwrote the previous amount", err)
	}

	req.RequestID = "request-0000000002"
	req.RequestDigest = strings.Repeat("e", 64)
	nextGrant, err := f.repo.AuthorizeGateway(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	unknown := gatewayTestSettlement(req, nextGrant, true, "unknown")
	if err := f.repo.SettleGateway(ctx, unknown); err != nil {
		t.Fatal(err)
	}
	bill.ProviderResponseID = ""
	if err := record(f.user.ID, nextGrant.ReservationID, bill); !errors.Is(err, ErrConflict) {
		t.Fatal("supplier statement line counted twice", err)
	}
	bill.LineRef = "line-8"
	if err := record(f.user.ID, nextGrant.ReservationID, bill); err != nil {
		t.Fatal(err)
	}
	if call := get(req.RequestID); call.State != "unknown" || call.Reconciliation != "usage_missing" ||
		call.Invoice == nil || call.Invoice.MatchBasis != "owner_mapping" || call.InvoiceDeltaMicros != nil {
		t.Fatalf("invoice changed governance resolution: %+v", call)
	}
	gatewayAssertUsage(t, f, 10, 10)
	page, err := f.repo.GatewayAudit(ctx, f.ws.ID, f.user.ID, 0, 50)
	if err != nil || !page.Valid {
		t.Fatalf("audit chain invalid: %+v %v", page, err)
	}
	recorded := 0
	for _, entry := range page.Items {
		if entry.Action != "gateway.invoice_recorded" {
			continue
		}
		recorded++
		if strings.Contains(string(entry.Payload), "bill-42") || !strings.Contains(string(entry.Payload), "invoiceDigest") {
			t.Fatal("audit exposes invoice data or omits its digest", entry.Payload)
		}
	}
	if recorded != 2 {
		t.Fatal("invoice audit duplicated or missing", recorded)
	}
}

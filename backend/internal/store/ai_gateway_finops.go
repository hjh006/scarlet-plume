package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
	"github.com/jackc/pgx/v5"
)

const gatewayFinOpsPageSize = 50

var (
	gatewayInvoiceRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,119}$`)
	gatewayCurrency   = regexp.MustCompile(`^[A-Z]{3}$`)
	gatewayReserveID  = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

type GatewayInvoiceInput struct {
	StatementRef       string `json:"statementRef"`
	LineRef            string `json:"lineRef"`
	Currency           string `json:"currency"`
	AmountMicros       *int64 `json:"amountMicros"`
	DocumentSHA256     string `json:"documentSha256,omitempty"`
	ProviderResponseID string `json:"providerResponseId,omitempty"`
}

type GatewayInvoiceLine struct {
	StatementRef   string    `json:"statementRef"`
	LineRef        string    `json:"lineRef"`
	Currency       string    `json:"currency"`
	AmountMicros   int64     `json:"amountMicros"`
	DocumentSHA256 string    `json:"documentSha256,omitempty"`
	MatchBasis     string    `json:"matchBasis"`
	RecordedBy     int64     `json:"recordedBy"`
	RecordedAt     time.Time `json:"recordedAt"`
}

type GatewayFinOpsCall struct {
	ReservationID            string                           `json:"reservationId"`
	RequestID                string                           `json:"requestId"`
	ParentRequestID          string                           `json:"parentRequestId,omitempty"`
	Attempt                  int                              `json:"attempt"`
	ApplicationID            string                           `json:"applicationId"`
	ModelID                  string                           `json:"modelId"`
	Provider                 string                           `json:"provider"`
	ProviderID               string                           `json:"providerId"`
	State                    string                           `json:"state"`
	CreatedAt                time.Time                        `json:"createdAt"`
	ReservedMicros           int64                            `json:"reservedMicros"`
	ChargedQuoteMicros       *int64                           `json:"chargedQuoteMicros"`
	Attempted                *bool                            `json:"attempted"`
	ProviderUsage            *aisecurity.GatewayProviderUsage `json:"providerUsage"`
	UsagePriceEstimateMicros *int64                           `json:"usagePriceEstimateMicros"`
	Invoice                  *GatewayInvoiceLine              `json:"invoice"`
	Reconciliation           string                           `json:"reconciliation"`
	InvoiceDeltaMicros       *int64                           `json:"invoiceDeltaMicros"`
}

type GatewayFinOpsPage struct {
	Items      []GatewayFinOpsCall `json:"items"`
	NextCursor string              `json:"nextCursor,omitempty"`
}

func (s *Store) GatewayFinOps(ctx context.Context, ws, actor int64, requestID, before string) (out GatewayFinOpsPage, err error) {
	if requestID != "" && !gatewayText(requestID, 128) || before != "" && !gatewayReserveID.MatchString(before) {
		return out, ErrInvalid
	}
	out.Items = []GatewayFinOpsCall{}
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		role, err := checkRole(ctx, tx, ws, actor, false)
		if err != nil {
			return err
		}
		if role != "owner" {
			return ErrForbidden
		}
		rows, err := tx.Query(ctx, `
			SELECT r.id,r.request_id,r.parent_request_id,r.attempt,r.application_id,r.model_id,
			    COALESCE(r.authorized->>'provider',''),COALESCE(r.authorized->>'providerId',''),
			    r.state,r.created_at,r.reserved_micros,r.actual_micros,
			    (r.last_audit->'execution'->>'attempted')::boolean,r.provider_usage,r.input_price,r.output_price,
			    CASE WHEN i.request_id IS NOT NULL THEN jsonb_build_object(
			        'statementRef',i.statement_ref,'lineRef',i.line_ref,'currency',i.currency,
			        'amountMicros',i.amount_micros,'documentSha256',i.document_sha256,
			        'matchBasis',i.match_basis,'recordedBy',i.recorded_by,'recordedAt',i.recorded_at) END
			FROM plume.ai_gateway_reservations r
			LEFT JOIN plume.ai_gateway_invoice_lines i USING (workspace_id, request_id)
			WHERE r.workspace_id=$1 AND r.authorized->>'kind'='model'
			  AND ($2='' OR r.request_id=$2 OR r.parent_request_id=$2)
			  AND ($3='' OR (r.created_at,r.id) < (
			      SELECT created_at,id FROM plume.ai_gateway_reservations WHERE workspace_id=$1 AND id=$3))
			ORDER BY r.created_at DESC,r.id DESC LIMIT $4
		`, ws, requestID, before, gatewayFinOpsPageSize+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var call GatewayFinOpsCall
			var inputPrice, outputPrice int64
			if err := rows.Scan(&call.ReservationID, &call.RequestID, &call.ParentRequestID, &call.Attempt, &call.ApplicationID, &call.ModelID,
				&call.Provider, &call.ProviderID, &call.State, &call.CreatedAt, &call.ReservedMicros, &call.ChargedQuoteMicros,
				&call.Attempted, &call.ProviderUsage, &inputPrice, &outputPrice, &call.Invoice); err != nil {
				return err
			}
			if usage := call.ProviderUsage; usage != nil {
				estimate := gatewayCost(usage.InputTokens, inputPrice) + gatewayCost(usage.OutputTokens, outputPrice)
				call.UsagePriceEstimateMicros = &estimate
			}
			call.Reconciliation = "invoice_missing"
			if call.Invoice != nil {
				switch {
				case call.Invoice.Currency != "USD":
					call.Reconciliation = "currency_not_comparable"
				case call.UsagePriceEstimateMicros == nil:
					call.Reconciliation = "usage_missing"
				default:
					delta := call.Invoice.AmountMicros - *call.UsagePriceEstimateMicros
					call.InvoiceDeltaMicros = &delta
					call.Reconciliation = "amount_difference"
					if delta == 0 {
						call.Reconciliation = "amount_match"
					}
				}
			}
			out.Items = append(out.Items, call)
		}
		if len(out.Items) > gatewayFinOpsPageSize {
			out.Items = out.Items[:gatewayFinOpsPageSize]
			out.NextCursor = out.Items[gatewayFinOpsPageSize-1].ReservationID
		}
		return rows.Err()
	})
	return out, err
}

// RecordGatewayInvoice attaches an owner-reviewed invoice line to an attempted
// model call. It cannot change quota, the admission record, or settlement state.
func (s *Store) RecordGatewayInvoice(ctx context.Context, ws, actor int64, reservationID string, in GatewayInvoiceInput) error {
	in.Currency = strings.ToUpper(strings.TrimSpace(in.Currency))
	if !gatewayReserveID.MatchString(reservationID) || !gatewayInvoiceRef.MatchString(in.StatementRef) ||
		!gatewayInvoiceRef.MatchString(in.LineRef) || !gatewayCurrency.MatchString(in.Currency) || in.AmountMicros == nil ||
		*in.AmountMicros < -1_000_000_000_000_000 || *in.AmountMicros > 1_000_000_000_000_000 ||
		in.DocumentSHA256 != "" && !gatewayHash.MatchString(in.DocumentSHA256) ||
		in.ProviderResponseID != "" && !gatewayText(in.ProviderResponseID, 255) {
		return ErrInvalid
	}
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		role, err := checkRole(ctx, tx, ws, actor, true)
		if err != nil {
			return err
		}
		if role != "owner" {
			return ErrForbidden
		}
		var requestID string
		var attempted *bool
		var savedJSON []byte
		var usage *aisecurity.GatewayProviderUsage
		err = tx.QueryRow(ctx, `SELECT request_id,(last_audit->'execution'->>'attempted')::boolean,authorized,provider_usage
			FROM plume.ai_gateway_reservations WHERE workspace_id=$1 AND id=$2 FOR UPDATE`, ws, reservationID).
			Scan(&requestID, &attempted, &savedJSON, &usage)
		if err != nil {
			return storeError(err)
		}
		var admitted gatewayReservationEvidence
		if err := json.Unmarshal(savedJSON, &admitted); err != nil {
			return err
		}
		if admitted.Kind != "model" || admitted.Provider == "" || attempted == nil || !*attempted {
			return ErrConflict
		}
		line := GatewayInvoiceLine{
			StatementRef: in.StatementRef, LineRef: in.LineRef, Currency: in.Currency,
			AmountMicros: *in.AmountMicros, DocumentSHA256: in.DocumentSHA256, MatchBasis: "owner_mapping",
		}
		if in.ProviderResponseID != "" {
			if usage == nil || usage.ResponseIDHash != aisecurity.GatewayProviderResponseIDHash(in.ProviderResponseID) {
				return ErrConflict
			}
			line.MatchBasis = "provider_response_id"
		}
		var prior GatewayInvoiceLine
		err = tx.QueryRow(ctx, `SELECT statement_ref,line_ref,currency,amount_micros,document_sha256,match_basis
			FROM plume.ai_gateway_invoice_lines WHERE workspace_id=$1 AND request_id=$2`, ws, requestID).
			Scan(&prior.StatementRef, &prior.LineRef, &prior.Currency, &prior.AmountMicros, &prior.DocumentSHA256, &prior.MatchBasis)
		if err == nil {
			if prior == line {
				return nil
			}
			return ErrConflict
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO plume.ai_gateway_invoice_lines
			(workspace_id,request_id,provider,statement_ref,line_ref,currency,amount_micros,document_sha256,match_basis,recorded_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			RETURNING recorded_at`, ws, requestID, admitted.Provider, line.StatementRef, line.LineRef,
			line.Currency, line.AmountMicros, line.DocumentSHA256, line.MatchBasis, actor).Scan(&line.RecordedAt)
		if err != nil {
			return storeError(err)
		}
		line.RecordedBy = actor
		return identityAudit(ctx, tx, ws, actor, "gateway.invoice_recorded", reservationID, map[string]any{
			"requestId": requestID, "providerId": admitted.ProviderID, "invoiceDigest": gatewayDigest(line),
		})
	})
}

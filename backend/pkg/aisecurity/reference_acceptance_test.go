package aisecurity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The test uses the public gateway protocol and separate HTTP handlers for the
// permission authority, model and ticket system. No customer data is involved.
func TestReferenceKnowledgeAndTicketAcceptance(t *testing.T) {
	const content = "Synthetic internal knowledge: the staffed shift starts at nine."
	var sourceRevoked, credentialRevoked atomic.Bool
	var modelCalls, ticketWrites atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var query struct {
			PrincipalID string `json:"principalId"`
		}
		if r.Header.Get("Authorization") != "Bearer "+sourceTestToken || json.NewDecoder(r.Body).Decode(&query) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		result := sourceTestReceipt(content)
		result["principalId"] = query.PrincipalID
		result["documents"].([]map[string]any)[0]["authorized"] = query.PrincipalID == "alice" && !sourceRevoked.Load()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}))
	defer source.Close()
	resolve, err := NewHTTPDocumentSource(source.URL, sourceTestToken, true)
	if err != nil {
		t.Fatal(err)
	}
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelCalls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), "staffed shift starts at nine") {
			t.Error("provider did not receive authorized source data")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"chat.completion","model":"enterprise","choices":[{"index":0,"message":{"role":"assistant","content":"Nine o’clock."},"finish_reason":"stop"}]}`)
	}))
	defer model.Close()
	tickets := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     string `json:"id"`
			Params struct {
				Arguments map[string]string `json:"arguments"`
			} `json:"params"`
		}
		if r.Header.Get("Mcp-Method") != "tools/call" || json.NewDecoder(r.Body).Decode(&call) != nil ||
			call.Params.Arguments["resource"] != "ticket-17" || call.Params.Arguments["resolution"] != "fixed" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ticketWrites.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"resultType":"complete","content":[{"type":"text","text":"fixture ticket updated"}]}}`, call.ID)
	}))
	defer tickets.Close()

	c, action := mcpFixture()
	c.Documents[0].AllowedPrincipalIDs = []string{"alice", "bob"}
	c.Models[0].ResponseFormat = "openai_chat"
	action.RequestID = "reference-ticket-update"
	approve(&c, &action)
	var audits []AuditRecord
	runtime, _ := runtimeFixture(t, func(context.Context) (Config, error) { return c, nil }, model.URL,
		func(_ context.Context, row AuditRecord) error { audits = append(audits, row); return nil }, nil)
	options := runtime.(*runtimeHandler).options
	options.ResolveDocuments = resolve
	options.Targets["tools"] = Target{URL: tickets.URL}
	options.Authenticate = func(_ context.Context, hash string) (Identity, error) {
		if hash == credential(aliceToken, "alice").TokenHash && !credentialRevoked.Load() {
			return Identity{ApplicationID: "app", PrincipalID: "alice"}, nil
		}
		if hash == credential(bobToken, "bob").TokenHash {
			return Identity{ApplicationID: "app", PrincipalID: "bob"}, nil
		}
		return Identity{}, fmt.Errorf("credential inactive")
	}
	gateway, err := NewGateway(GatewayOptions{Runtime: options})
	if err != nil {
		t.Fatal(err)
	}
	expect := func(label string, token string, request Request, status int, calls, writes int32) {
		t.Helper()
		result := callRuntime(t, gateway, token, wire(request))
		if result.Code != status || modelCalls.Load() != calls || ticketWrites.Load() != writes {
			t.Fatalf("%s: status %d, model calls %d, writes %d, response %s", label, result.Code, modelCalls.Load(), ticketWrites.Load(), result.Body)
		}
	}

	query := testRequest("model")
	query.ModelID, query.DocumentIDs, query.Input = "enterprise", []string{"doc"}, `{"prompt":"Summarize the shift"}`
	expect("authorized live read", aliceToken, query, http.StatusOK, 1, 0)
	expect("source denies another employee", bobToken, query, http.StatusForbidden, 1, 0)
	unapproved := action
	unapproved.ApprovalID = ""
	expect("tool without approval", aliceToken, unapproved, http.StatusForbidden, 1, 0)
	expect("approved exact ticket write", aliceToken, action, http.StatusOK, 1, 1)
	last := audits[len(audits)-1]
	if last.Decision.PrincipalID != "alice" || !last.Decision.RequiresApproval || last.Execution.Outcome != "succeeded" ||
		c.Approvals[0].ApprovedBy == last.Decision.PrincipalID {
		t.Fatal("ticket effect was not linked to the approved request and employee")
	}
	sourceRevoked.Store(true)
	query.RequestID = "reference-after-document-revocation"
	expect("source revocation", aliceToken, query, http.StatusForbidden, 1, 1)
	credentialRevoked.Store(true)
	action.RequestID = "reference-after-credential-revocation"
	expect("tool credential revocation", aliceToken, action, http.StatusUnauthorized, 1, 1)
}

package aisecurity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGatewayProjectsValidatedProviderUsageWithoutReleasingIt(t *testing.T) {
	for _, test := range []struct {
		name       string
		provider   string
		stream     bool
		fixed      bool
		wantCode   int
		wantTokens bool
	}{
		{name: "fixed JSON", provider: "openai", fixed: true, wantCode: 200, wantTokens: true},
		{name: "fixed SSE", provider: "openai", stream: true, fixed: true, wantCode: 200, wantTokens: true},
		{name: "blocked output still metered", provider: "openai", wantCode: 403, wantTokens: true},
		{name: "missing token split", provider: "openai", wantCode: 200},
		{name: "wrong model", provider: "openai", wantCode: 422},
	} {
		t.Run(test.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if test.fixed && req.URL.Path != "/openai/v1/chat/completions" {
					t.Errorf("fixed gateway used unexpected path %s", req.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				usage := `{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}`
				if test.stream {
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n",
						`{"id":"upstream-secret-id","object":"chat.completion.chunk","model":"enterprise","choices":[{"index":0,"delta":{"content":"allowed answer"},"finish_reason":"stop"}],"extra_fields":{"claimed_cost":1234}}`,
						`{"id":"upstream-secret-id","object":"chat.completion.chunk","model":"enterprise","choices":[],"usage":`+usage+`}`)
					return
				}
				if test.name == "missing token split" {
					usage = `{"total_tokens":5}`
				}
				model := "enterprise"
				if test.name == "wrong model" {
					model = "unexpected"
				}
				answer := "allowed answer"
				if test.wantCode == 403 {
					answer = "person@example.com"
				}
				suffix := "}"
				if test.fixed {
					suffix = `,"extra_fields":{"claimed_cost":1234}}`
				}
				io.WriteString(w, `{"id":"upstream-secret-id","object":"chat.completion","model":"`+model+
					`","choices":[{"index":0,"message":{"role":"assistant","content":"`+answer+`"},"finish_reason":"stop"}],"usage":`+usage+suffix)
			}))
			defer up.Close()
			c := fixture()
			c.Models = c.Models[:1]
			c.Applications[0].ModelIDs = []string{"enterprise"}
			c.Models[0].Provider = test.provider
			c.Models[0].ResponseFormat = "openai_chat"
			var profile *BifrostProfile
			target := up.URL
			if test.fixed {
				profile = &BifrostProfile{Provider: test.provider, Region: "CN", EndpointRef: "env:SCARLET_GATEWAY_ENDPOINT",
					BaseURL: "https://provider.example/v1", APIKeyEnv: "SCARLET_GATEWAY_PROVIDER_KEY",
					Models: []string{"enterprise"}, Port: up.Listener.Addr().(*net.TCPAddr).Port}
				target = BifrostRuntimeURL(*profile)
			}
			var records []AuditRecord
			runtime, _ := runtimeFixture(t, func(context.Context) (Config, error) { return c, nil }, target,
				func(_ context.Context, record AuditRecord) error { records = append(records, record); return nil }, nil)
			gateway, err := NewGateway(GatewayOptions{Runtime: runtime.(*runtimeHandler).options, Bifrost: profile})
			if err != nil {
				t.Fatal(err)
			}
			body := `{"model":"enterprise","messages":[{"role":"user","content":"safe"}]}`
			if test.stream {
				body = strings.TrimSuffix(body, "}") + `,"stream":true}`
			}
			out := gatewayRequest(gateway, "/v1/chat/completions", aliceToken, body, "gateway-provider-usage-123")
			if out.Code != test.wantCode || strings.Contains(out.Body.String(), "upstream-secret-id") ||
				strings.Contains(out.Body.String(), "claimed_cost") || strings.Contains(out.Body.String(), "\"usage\"") {
				t.Fatalf("unexpected public response %d %s", out.Code, out.Body.String())
			}
			var terminal *GatewayProviderUsage
			for _, record := range records {
				if record.Stage == "completed" {
					terminal = record.ProviderUsage
				} else if record.ProviderUsage != nil {
					t.Fatal("usage reached a pre-execution record")
				}
			}
			if (terminal != nil) != test.wantTokens {
				t.Fatalf("usage presence mismatch: %+v", records)
			}
			if terminal == nil {
				return
			}
			source := GatewayUsageDirect
			if test.fixed {
				source = GatewayUsageFixedBifrost
			}
			if terminal.InputTokens != 2 || terminal.OutputTokens != 3 || terminal.TotalTokens != 5 ||
				terminal.Source != source || terminal.ResponseIDHash != GatewayProviderResponseIDHash("upstream-secret-id") {
				t.Fatalf("incorrect metering projection: %+v", terminal)
			}
			raw, _ := json.Marshal(records)
			if strings.Contains(string(raw), "upstream-secret-id") || strings.Contains(string(raw), "claimed_cost") {
				t.Fatal("runtime audit disclosed raw provider metadata", string(raw))
			}
		})
	}
}

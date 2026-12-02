package aisecurity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const (
	GatewayUsageFixedBifrost = "fixed_bifrost_openai_chat"
	GatewayUsageDirect       = "configured_openai_chat"
)

// GatewayProviderUsage records token counts reported by a configured upstream.
// Neither those counts nor Bifrost's transport extensions prove an invoice.
type GatewayProviderUsage struct {
	Source         string `json:"source"`
	InputTokens    int64  `json:"inputTokens"`
	OutputTokens   int64  `json:"outputTokens"`
	TotalTokens    int64  `json:"totalTokens"`
	ResponseIDHash string `json:"responseIdHash,omitempty"`
}

type gatewayUsageKey struct{}

func GatewayProviderResponseIDHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// raw has already passed the model output schema and target verification.
// Projection happens before DLP so a policy-blocked response can still carry
// metering evidence. The public response, cache, and budget do not use it.
func withGatewayProviderUsage(ctx context.Context, raw []byte, model Model, fixedBifrost bool, streamResponseID string) context.Context {
	if callID, _ := ctx.Value(gatewayCallIDKey{}).(string); callID == "" || model.ResponseFormat != "openai_chat" {
		return ctx
	}
	var envelope struct {
		ID    string      `json:"id"`
		Usage *modelUsage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Usage == nil {
		return ctx
	}
	usage := envelope.Usage
	if !usage.valid() || usage.PromptTokens == nil || usage.CompletionTokens == nil || usage.TotalTokens == nil {
		return ctx
	}
	evidence := &GatewayProviderUsage{
		Source: GatewayUsageDirect, InputTokens: *usage.PromptTokens,
		OutputTokens: *usage.CompletionTokens, TotalTokens: *usage.TotalTokens,
	}
	if fixedBifrost {
		evidence.Source = GatewayUsageFixedBifrost
	}
	if streamResponseID != "" {
		evidence.ResponseIDHash = GatewayProviderResponseIDHash(streamResponseID)
	} else if envelope.ID != "" {
		evidence.ResponseIDHash = GatewayProviderResponseIDHash(envelope.ID)
	}
	return context.WithValue(ctx, gatewayUsageKey{}, evidence)
}

package aisecurity

import (
	"bytes"
	"encoding/json"
	"errors"
)

type chatResponseUsage struct {
	modelUsage
	PromptDetails json.RawMessage `json:"prompt_tokens_details,omitempty"`
}

func (u *chatResponseUsage) valid(provider string) bool {
	if u == nil {
		return true
	}
	if !u.modelUsage.valid() {
		return false
	}
	if len(u.PromptDetails) == 0 {
		return true
	}
	var details struct {
		CachedTokens *int64 `json:"cached_tokens"`
	}
	if provider != "llama.cpp" || u.PromptTokens == nil || strictJSON(bytes.NewReader(u.PromptDetails), &details) != nil {
		return false
	}
	return details.CachedTokens != nil && *details.CachedTokens >= 0 && *details.CachedTokens <= *u.PromptTokens
}

type llamaChatTimings struct {
	CacheTokens        int64   `json:"cache_n"`
	PromptTokens       int64   `json:"prompt_n"`
	PromptMillis       float64 `json:"prompt_ms"`
	PromptMillisPer    float64 `json:"prompt_per_token_ms"`
	PromptPerSecond    float64 `json:"prompt_per_second"`
	PredictedTokens    int64   `json:"predicted_n"`
	PredictedMillis    float64 `json:"predicted_ms"`
	PredictedMillisPer float64 `json:"predicted_per_token_ms"`
	PredictedPerSecond float64 `json:"predicted_per_second"`
}

func (timing *llamaChatTimings) valid() bool {
	if timing == nil || timing.CacheTokens < 0 || timing.PromptTokens < 0 || timing.PredictedTokens < 0 {
		return false
	}
	for _, value := range []float64{timing.PromptMillis, timing.PromptMillisPer, timing.PromptPerSecond,
		timing.PredictedMillis, timing.PredictedMillisPer, timing.PredictedPerSecond} {
		if value < 0 {
			return false
		}
	}
	return true
}

// normalizeModelOutput is opt-in to retain existing JSON clients. A normalized
// chat result contains only checked text, never raw provider extension fields.
func normalizeModelOutput(raw []byte, model Model) ([]byte, error) {
	if model.ResponseFormat != "openai_chat" {
		return raw, nil
	}
	var response struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		Model   string `json:"model"`
		Choices []struct {
			Index   int `json:"index"`
			Message struct {
				Role    string  `json:"role"`
				Content *string `json:"content"`
				Refusal *string `json:"refusal,omitempty"`
			} `json:"message"`
			FinishReason string          `json:"finish_reason"`
			Logprobs     json.RawMessage `json:"logprobs,omitempty"`
		} `json:"choices"`
		Usage             *chatResponseUsage `json:"usage,omitempty"`
		SystemFingerprint *string            `json:"system_fingerprint,omitempty"`
		ServiceTier       string             `json:"service_tier,omitempty"`
		Timings           json.RawMessage    `json:"timings,omitempty"`
	}
	if strictJSON(bytes.NewReader(raw), &response) != nil || response.Object != "chat.completion" ||
		len(response.Choices) != 1 || !response.Usage.valid(model.Provider) {
		return nil, errors.New("unsupported model response schema")
	}
	if len(response.Timings) != 0 {
		var timing *llamaChatTimings
		if model.Provider != "llama.cpp" || strictJSON(bytes.NewReader(response.Timings), &timing) != nil || !timing.valid() {
			return nil, errors.New("unsupported model timing metadata")
		}
	}
	expected := model.UpstreamModel
	if expected == "" {
		expected = model.ID
	}
	choice := response.Choices[0]
	if response.Model != expected || choice.Index != 0 || choice.Message.Role != "assistant" || choice.Message.Content == nil || choice.Message.Refusal != nil && *choice.Message.Refusal != "" || choice.FinishReason != "stop" && choice.FinishReason != "length" {
		return nil, errors.New("model response selector or text completion invalid")
	}
	return json.Marshal(struct {
		Model        string `json:"model"`
		Output       string `json:"output"`
		FinishReason string `json:"finishReason"`
	}{response.Model, *choice.Message.Content, choice.FinishReason})
}

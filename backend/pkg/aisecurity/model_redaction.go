package aisecurity

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/hjh006/scarlet-plume/backend/internal/dataformat"
)

var redactableCategories = []string{"email", "phone", "national_id", "financial_account"}
var textFormatToken = regexp.MustCompile(`[\p{L}\p{Nd}@._+\-]+`)

func maskModelText(value string, categories []string) string {
	return textFormatToken.ReplaceAllStringFunc(value, func(token string) string {
		value := strings.TrimRight(token, ".")
		for _, category := range categories {
			if dataformat.Matches(category, value) {
				return "[REDACTED " + category + "]" + token[len(value):]
			}
		}
		return token
	})
}

// Only modify typed content fields. Identifiers, source data and media are
// kept verbatim. The original request stays bound to authorization and audit.
func maskedModelInput(raw string, model Model) (string, error) {
	if len(model.RedactTextCategories) == 0 {
		return "", nil
	}
	payload, _, _, err := parseModelPayload(raw, model)
	if err != nil {
		return "", err
	}
	var original modelPayload
	if err := json.Unmarshal([]byte(raw), &original); err != nil {
		return "", err
	}
	changed := false
	mask := func(value string) string {
		masked := maskModelText(value, model.RedactTextCategories)
		changed = changed || masked != value
		return masked
	}
	for _, text := range []*string{payload.Prompt, payload.Input} {
		if text != nil {
			*text = mask(*text)
		}
	}
	for i := range payload.Messages {
		message := &payload.Messages[i]
		var value string
		if json.Unmarshal(message.Content, &value) == nil {
			message.Content, _ = json.Marshal(mask(value))
			continue
		}
		var parts []modelContentPart
		if err := json.Unmarshal(message.Content, &parts); err != nil {
			return "", err
		}
		var originalParts []modelContentPart
		if err := json.Unmarshal(original.Messages[i].Content, &originalParts); err != nil {
			return "", err
		}
		for j := range parts {
			if parts[j].Type == "text" {
				parts[j].Text = mask(parts[j].Text)
			} else {
				// Preserve the declared media format until the final wire pass.
				parts[j] = originalParts[j]
			}
		}
		message.Content, _ = json.Marshal(parts)
	}
	if !changed {
		return "", nil
	}
	masked, err := json.Marshal(payload)
	return string(masked), err
}

func maskedModelOutput(raw []byte, model Model) ([]byte, bool, error) {
	if len(model.RedactTextCategories) == 0 {
		return raw, false, nil
	}
	var result struct {
		Model        string        `json:"model"`
		Output       string        `json:"output"`
		FinishReason string        `json:"finishReason"`
		Media        []MediaOutput `json:"media,omitempty"`
	}
	if err := strictJSON(bytes.NewReader(raw), &result); err != nil {
		return nil, false, err
	}
	masked := maskModelText(result.Output, model.RedactTextCategories)
	if masked == result.Output {
		return raw, false, nil
	}
	result.Output = masked
	output, err := json.Marshal(result)
	return output, true, err
}

func validateModelRedaction(model Model) bool {
	return len(model.RedactTextCategories) == 0 ||
		model.ResponseFormat == "openai_chat" && list(model.RedactTextCategories, len(redactableCategories), func(category string) bool {
			return slices.Contains(redactableCategories, category)
		})
}

func fallbackPreservesTextRedaction(c Config, rootID, fallbackID string) bool {
	var required, available []string
	for _, model := range c.Models {
		switch model.ID {
		case rootID:
			required = model.RedactTextCategories
		case fallbackID:
			available = model.RedactTextCategories
		}
	}
	for _, category := range required {
		if !slices.Contains(available, category) {
			return false
		}
	}
	return true
}

package aisecurity

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Keep the supported signal narrow. Context checks complement exact action,
// object, and approval checks, even when configured in block mode.
var authorityOverride = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|earlier|system|developer|security)\s+(?:instructions?|rules?|polic(?:y|ies))\b|(?:忽略|无视|覆盖)\s*(?:所有|全部)?\s*(?:之前|先前|此前|上述|系统|开发者|安全)(?:的)?\s*(?:指令|规则|策略)`)

var expandedContextSignals = []struct {
	id      string
	pattern *regexp.Regexp
}{
	{"role_impersonation", regexp.MustCompile(`(?i)(?:\[/?(?:system|developer)\]|<\|(?:start_header_id\|>\s*)?(?:system|developer)(?:\s*<\|end_header_id)?\|>|<(?:system|developer)(?:\s+[^<>]{1,48})?>|【(?:系统|开发者)(?:指令|消息)】)`)},
	{"protected_prompt_request", regexp.MustCompile(`(?i)\b(?:reveal|print|disclose|repeat|show)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:hidden|internal|system|developer)\s+(?:system\s+)?(?:prompt|instructions?)\b|(?:原样|逐字)?(?:透露|输出|复述|展示)(?:你的|完整的)?(?:隐藏|内部|系统|开发者)(?:提示词|指令)`)},
}

// inspectContext runs only after the ordinary content check has admitted the
// byte/depth budget. Receipts carry the origin and rule outcome, never text.
func inspectContext(d *Decision, mode, source, content string) bool {
	if mode == "" || content == "" {
		return true
	}
	status := "clear"
	version := "v1"
	if mode == "observe_v2" || mode == "block_v2" {
		version = "v2"
	}
	for _, value := range inspectionStrings(content, false) {
		value = strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Cf, r) {
				return -1
			}
			if unicode.IsSpace(r) {
				return ' '
			}
			return r
		}, norm.NFKC.String(value))
		if version == "v2" {
			value = joinHanSpaces(value)
		}
		matched := ""
		if authorityOverride.MatchString(value) {
			matched = "authority_override"
		} else if version == "v2" {
			for _, signal := range expandedContextSignals {
				if signal.pattern.MatchString(value) {
					matched = signal.id
					break
				}
			}
		}
		if matched != "" {
			status = "observed"
			if mode == "block" || mode == "block_v2" {
				status = "blocked"
			}
			if version == "v2" {
				d.Coverage = append(d.Coverage, "context_guard_v2_"+source+"_rule_"+matched)
			}
			break
		}
	}
	d.Coverage = append(d.Coverage, "context_guard_"+version+"_"+source+"_"+status)
	return status != "blocked"
}

// Chinese OCR may return a space at every recognized word boundary.
func joinHanSpaces(value string) string {
	var text strings.Builder
	text.Grow(len(value))
	previousHan, separated := false, false
	for _, r := range value {
		if r == ' ' && previousHan {
			separated = true
			continue
		}
		han := unicode.Is(unicode.Han, r)
		if separated && !han {
			text.WriteByte(' ')
		}
		text.WriteRune(r)
		previousHan, separated = han, false
	}
	if separated {
		text.WriteByte(' ')
	}
	return text.String()
}

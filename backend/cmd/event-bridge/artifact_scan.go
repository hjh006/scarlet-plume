package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

const artifactScanFormat = "ai_artifact_scan"
const artifactScanVersion = "scarlet-artifact-scan-report-v1"
const artifactScanMaxBytes = 64 << 10
const artifactScanMaxFindings = 32

var artifactScanDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var artifactScanID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$`)

type artifactScanPin struct {
	Kind, SHA256, ScannerID string
}

func (p artifactScanPin) valid() bool {
	return (p.Kind == "model_weights" || p.Kind == "dataset") && artifactScanDigest.MatchString(p.SHA256) &&
		artifactScanID.MatchString(p.ScannerID)
}

type artifactScanReport struct {
	Version    string                `json:"version"`
	ScannerID  string                `json:"scannerId"`
	ReportID   string                `json:"reportId"`
	Kind       string                `json:"artifactKind"`
	SHA256     string                `json:"artifactSha256"`
	ObservedAt time.Time             `json:"observedAt"`
	Findings   []artifactScanFinding `json:"findings"`
}

type artifactScanFinding struct {
	RuleID   string `json:"ruleId"`
	Class    string `json:"class"`
	Severity string `json:"severity"`
	Count    int64  `json:"count"`
}

// projectArtifactScan carries positive claims from an approved scanner report
// into the existing source event contract. Findings can never clear a check.
func projectArtifactScan(raw []byte, pin artifactScanPin, assetID int64, now time.Time) ([]store.SecurityEventInput, error) {
	invalid := errors.New("invalid AI artifact scanner report or pin")
	if !pin.valid() || len(raw) > artifactScanMaxBytes || !utf8.Valid(raw) || assetID < 0 {
		return nil, invalid
	}
	tokens := json.NewDecoder(bytes.NewReader(raw))
	tokens.UseNumber()
	if !artifactScanUniqueKeys(tokens, 0) {
		return nil, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var report artifactScanReport
	if decoder.Decode(&report) != nil || report.Version != artifactScanVersion ||
		report.Kind != pin.Kind || report.SHA256 != pin.SHA256 || report.ScannerID != pin.ScannerID ||
		!artifactScanID.MatchString(report.ReportID) || report.Findings == nil || len(report.Findings) > artifactScanMaxFindings {
		return nil, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid
	}
	observed := report.ObservedAt.UTC().Truncate(time.Microsecond)
	if observed.Before(now.Add(-7*24*time.Hour)) || observed.After(now.Add(5*time.Minute)) {
		return nil, invalid
	}
	events := make([]store.SecurityEventInput, 0, len(report.Findings))
	seen := make(map[string]bool, len(report.Findings))
	for _, finding := range report.Findings {
		category := artifactScanCategory(pin.Kind, finding.Class)
		if category == "" || !artifactScanID.MatchString(finding.RuleID) || seen[finding.RuleID] ||
			finding.Count < 1 || finding.Count > 1_000_000_000 {
			return nil, invalid
		}
		switch finding.Severity {
		case "low", "medium", "high", "critical":
		default:
			return nil, invalid
		}
		seen[finding.RuleID] = true
		rule := artifactScanReference(pin.ScannerID, finding.RuleID)
		events = append(events, store.SecurityEventInput{
			EventID: "ai-scan:" + artifactScanReference(pin.Kind, pin.SHA256, pin.ScannerID, report.ReportID, finding.RuleID),
			AssetID: assetID, ObservedAt: observed, Outcome: "observed", Category: category,
			Rule:    "ai-scan:" + pin.Kind + ":" + finding.Class + ":" + rule,
			Service: "sha256:" + pin.SHA256, Severity: finding.Severity, Count: finding.Count, WindowSeconds: 1,
		})
	}
	return events, nil
}

func artifactScanReference(parts ...string) string {
	raw, _ := json.Marshal(parts)
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func artifactScanCategory(kind, class string) string {
	switch class {
	case "embedded_malware":
		return "malware"
	case "integrity_violation", "provenance_violation", "known_vulnerability":
		return "config"
	case "unsafe_serialization":
		if kind == "model_weights" {
			return "config"
		}
	case "sensitive_data":
		if kind == "dataset" {
			return "custom"
		}
	case "poisoning_indicator":
		if kind == "dataset" {
			return "config"
		}
	}
	return ""
}

// JSON v1 otherwise accepts repeated object members. Compare field names
// case-insensitively because the typed decoder accepts those spellings too.
func artifactScanUniqueKeys(decoder *json.Decoder, depth int) bool {
	if depth > 3 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return false
			}
			name, ok := key.(string)
			name = strings.ToLower(name)
			if !ok || !artifactScanID.MatchString(name) || seen[name] || !artifactScanUniqueKeys(decoder, depth+1) {
				return false
			}
			seen[name] = true
		}
	case json.Delim('['):
		for decoder.More() {
			if !artifactScanUniqueKeys(decoder, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = decoder.Token()
	return err == nil
}

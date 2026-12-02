package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

var errHostNoAlert = errors.New("host protection status has no alertable target condition")

// projectHostStatus converts a timestamped "shirudo status --json" report
// into the existing metadata-only security event type.
func projectHostStatus(raw []byte) (store.SecurityEventInput, error) {
	var input struct {
		ObservedAt time.Time       `json:"observedAt"`
		Status     json.RawMessage `json:"status"`
	}
	var status struct {
		Schema   int    `json:"schema"`
		IsTarget *bool  `json:"is_target"`
		Verdict  string `json:"status"`
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.ObservedAt.IsZero() {
		return store.SecurityEventInput{}, errors.New("invalid host protection status envelope")
	}
	var trailing json.RawMessage
	if decoder.Decode(&trailing) != io.EOF {
		return store.SecurityEventInput{}, errors.New("multiple host protection status values")
	}
	// Drop all other fields, including host, condition descriptions and keys.
	if err := json.Unmarshal(input.Status, &status); err != nil || status.Schema != 1 || status.IsTarget == nil {
		return store.SecurityEventInput{}, errors.New("invalid host protection status report")
	}

	var severity string
	switch status.Verdict {
	case "tampered":
		severity = "critical"
	case "lsm-off":
		severity = "high"
	case "degraded":
		severity = "medium"
	case "ok", "init-pending", "reboot-pending":
		return store.SecurityEventInput{}, errHostNoAlert
	default:
		return store.SecurityEventInput{}, errors.New("unsupported host protection status verdict")
	}
	if !*status.IsTarget {
		return store.SecurityEventInput{}, errHostNoAlert
	}

	// A source is enrolled for one target. Using the collection timestamp keeps
	// retries of the same report idempotent without forwarding host identity.
	// Keep the event and rule prefixes stable for stored events and replays.
	observedAt := input.ObservedAt.UTC().Truncate(time.Microsecond)
	digest := sha256.Sum256([]byte(observedAt.Format(time.RFC3339Nano) + "\n" + status.Verdict))
	return store.SecurityEventInput{
		Outcome:       "observed",
		EventID:       "shirudo:status:" + hex.EncodeToString(digest[:]),
		ObservedAt:    observedAt,
		Category:      "custom",
		Rule:          "shirudo:status:" + status.Verdict,
		Severity:      severity,
		Count:         1,
		WindowSeconds: 1,
	}, nil
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

var errHostTelemetryNoSignal = errors.New("host protection snapshot has no matching observation")

// projectHostTelemetry accepts one native kernel-obs decoder JSON line.
// Only aggregate observations are forwarded. A snapshot cannot prove a denial,
// a cleared finding, or the integrity of a target.
func projectHostTelemetry(raw []byte) (store.SecurityEventInput, error) {
	var snapshot struct {
		Schema   int    `json:"schema"`
		Upatch   string `json:"upatch"`
		Map      string `json:"map"`
		Interval *struct {
			Since string `json:"since_unix_nano"`
			Peek  *bool  `json:"peek"`
		} `json:"interval"`
		Records []struct {
			Kind  json.RawMessage `json:"kind"`
			Mode  json.RawMessage `json:"mode"`
			Count string          `json:"count"`
			First string          `json:"first_seen_unix_nano"`
			Last  string          `json:"last_seen_unix_nano"`
		} `json:"records"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil || snapshot.Schema != 1 || snapshot.Upatch != "kernel-obs" || snapshot.Records == nil {
		return store.SecurityEventInput{}, errors.New("invalid host protection kernel-obs snapshot")
	}

	var severity string
	switch snapshot.Map {
	case "priv":
		severity = "high"
	case "file":
		severity = "medium"
	default:
		return store.SecurityEventInput{}, errors.New("unsupported host protection kernel-obs map")
	}
	if len(snapshot.Records) == 0 {
		return store.SecurityEventInput{}, errHostTelemetryNoSignal
	}
	if snapshot.Interval == nil || snapshot.Interval.Peek == nil {
		return store.SecurityEventInput{}, errors.New("missing host protection snapshot interval")
	}
	if *snapshot.Interval.Peek {
		return store.SecurityEventInput{}, errHostTelemetryNoSignal
	}
	since, err := strconv.ParseInt(snapshot.Interval.Since, 10, 64)
	if err != nil || since <= 0 {
		return store.SecurityEventInput{}, errors.New("invalid host protection snapshot timestamp")
	}

	const maxCount = 1_000_000_000
	var count, latest int64
	for _, record := range snapshot.Records {
		// Routine privilege requests and read-only watched opens are not raised
		// as findings. Some upstream enumerations are numeric when unrecognized.
		anomaly := snapshot.Map == "priv" && string(record.Kind) == `"cred_anomaly"`
		writeOpen := snapshot.Map == "file" && (string(record.Mode) == `"w"` || string(record.Mode) == `"rw"`)
		if !anomaly && !writeOpen {
			continue
		}
		observations, countErr := strconv.ParseInt(record.Count, 10, 64)
		first, firstErr := strconv.ParseInt(record.First, 10, 64)
		last, lastErr := strconv.ParseInt(record.Last, 10, 64)
		if countErr != nil || firstErr != nil || lastErr != nil || observations < 1 || observations > maxCount-count || first < since || last < first {
			return store.SecurityEventInput{}, errors.New("invalid host protection observation count or timestamps")
		}
		latest = max(latest, last)
		count += observations
	}
	if count == 0 {
		return store.SecurityEventInput{}, errHostTelemetryNoSignal
	}
	window := time.Duration(latest - since)
	if window > 24*time.Hour {
		return store.SecurityEventInput{}, errors.New("host protection observation window exceeds one day")
	}

	// A dedicated source represents one target. The native interval identity
	// makes retries idempotent without forwarding any host or process values.
	// Keep the event and rule prefixes stable for stored events and replays.
	digest := sha256.Sum256([]byte(snapshot.Map + "\n" + strconv.FormatInt(since, 10) + "\n" + strconv.FormatInt(latest, 10)))
	return store.SecurityEventInput{
		EventID:       "shirudo:kernel-obs:" + hex.EncodeToString(digest[:]),
		ObservedAt:    time.Unix(0, latest).UTC().Truncate(time.Microsecond),
		Outcome:       "observed",
		Category:      "access",
		Rule:          "shirudo:kernel-obs." + snapshot.Map,
		Severity:      severity,
		Count:         count,
		WindowSeconds: max(1, int((window+time.Second-1)/time.Second)),
	}, nil
}

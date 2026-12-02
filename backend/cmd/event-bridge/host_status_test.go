package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestProjectHostTargetStatus(t *testing.T) {
	for _, tc := range []struct {
		verdict  string
		severity string
		digest   string
	}{
		{"tampered", "critical", "e057943f41a9f551e61f0af2e0650425cb791df9a53a30d12c4f92129e279587"},
		{"lsm-off", "high", "8d2d5bfcd68d1d0bd297e904e9a967ad096d2f45a3796b1abe7c2e6c21e2675d"},
		{"degraded", "medium", "07511262d380717b9cc0916cef35a9d4421367805f9f0c8344f52c08c8dc2289"},
		{verdict: "ok"},
		{verdict: "init-pending"},
		{verdict: "reboot-pending"},
	} {
		t.Run(tc.verdict, func(t *testing.T) {
			report := fmt.Sprintf(`{"observedAt":"2026-11-27T14:08:26.123456789+08:00","status":{
				"schema":1,"is_target":true,"status":%q,"host":"private-host",
				"reason":"private-reason","certs":[{"fingerprint":"private-fingerprint"}]
			}}`, tc.verdict)
			event, err := projectEvent("host_status", []byte(report))
			if tc.severity == "" {
				if !errors.Is(err, errHostNoAlert) || event.EventID != "" {
					t.Fatalf("expected no event, got %#v, %v", event, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			expectedTime := time.Date(2026, time.November, 27, 6, 8, 26, 123456000, time.UTC)
			if event.Category != "custom" || event.Outcome != "observed" || event.Severity != tc.severity ||
				event.Rule != "shirudo:status:"+tc.verdict || event.ObservedAt != expectedTime ||
				event.Count != 1 || event.WindowSeconds != 1 || event.EventID != "shirudo:status:"+tc.digest {
				t.Fatalf("unexpected event %#v", event)
			}
			encoded, err := json.Marshal(event)
			if err != nil || strings.Contains(string(encoded), "private-") {
				t.Fatalf("status metadata crossed the projection boundary: %s (%v)", encoded, err)
			}
			replay := fmt.Sprintf(`{"status":{"schema":1,"status":%q,"is_target":true},"observedAt":"2026-11-27T06:08:26.123456Z"}`, tc.verdict)
			if repeated, err := projectEvent(canonicalFormat("shirudo_status"), []byte(replay)); err != nil || repeated != event {
				t.Fatalf("equivalent report was not idempotent: %#v, %v", repeated, err)
			}
			change := strings.Replace(replay, "06:08:26", "06:08:27", 1)
			if newer, err := projectHostStatus([]byte(change)); err != nil || newer.EventID == event.EventID {
				t.Fatalf("new collection reused the prior event identity: %#v, %v", newer, err)
			}
		})
	}
}

func TestProjectHostNoAlertForOperator(t *testing.T) {
	report := `{"observedAt":"2026-11-27T06:08:26Z","status":{"schema":1,"is_target":false,"status":"lsm-off","is_operator":true}}`
	event, err := projectHostStatus([]byte(report))
	if !errors.Is(err, errHostNoAlert) || event.EventID != "" {
		t.Fatalf("expected no event for an operator-only status report, got %#v, %v", event, err)
	}
}

func TestProjectHostRejectsMalformedStatus(t *testing.T) {
	valid := `{"observedAt":"2026-11-27T06:08:26Z","status":{"schema":1,"is_target":true,"status":"tampered"}}`
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"bad timestamp", strings.Replace(valid, "2026-11-27T06:08:26Z", "unknown", 1)},
		{"missing timestamp", `{"status":{"schema":1,"is_target":true,"status":"tampered"}}`},
		{"schema", strings.Replace(valid, `"schema":1`, `"schema":2`, 1)},
		{"undocumented verdict", strings.Replace(valid, "tampered", "future-status", 1)},
		{"missing target", strings.Replace(valid, `"is_target":true,`, "", 1)},
		{"unsupported outer field", strings.Replace(valid, `"observedAt"`, `"workspace":36,"observedAt"`, 1)},
		{"another value", valid + "\n{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if event, err := projectHostStatus([]byte(tc.raw)); err == nil || errors.Is(err, errHostNoAlert) || event.EventID != "" {
				t.Fatalf("expected invalid input, got %#v, %v", event, err)
			}
		})
	}
}

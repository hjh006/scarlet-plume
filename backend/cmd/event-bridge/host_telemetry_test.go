package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHostKernelObservationProjection(t *testing.T) {
	const snapshot = `{
		"schema":1,"upatch":"kernel-obs","map":"priv",
		"interval":{"since_unix_nano":"1795564800000000000","used":3,"overflow":1,"lost":2,"peek":false},
		"records":[
			{"kind":"cred_anomaly","count":"2","first_seen_unix_nano":"1795564801000000000","last_seen_unix_nano":"1795564801200000000","name":"private-process-name","pid":1234},
			{"kind":"cred_anomaly","count":"3","first_seen_unix_nano":"1795564801500000000","last_seen_unix_nano":"1795564802500000000","detail":"private-auth-context"},
			{"kind":"mprotect_exec","count":"9","first_seen_unix_nano":"1795564802000000000","last_seen_unix_nano":"1795564803500000000"}
		]}`
	event, err := projectEvent("host_telemetry", []byte(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	if event.EventID != "shirudo:kernel-obs:dda45699bf6450bc257e7112e1c579f5fc05c983c07ab873d1740e2df78124ac" ||
		event.Rule != "shirudo:kernel-obs.priv" || event.Category != "access" || event.Severity != "high" || event.Outcome != "observed" || event.Count != 5 || event.WindowSeconds != 3 || !event.ObservedAt.Equal(time.Unix(0, 1795564802500000000)) {
		t.Fatalf("unexpected projected event: %+v", event)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"private-process-name", "private-auth-context", "mprotect_exec", `"pid"`, `"interval"`} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("unexpected source field %q in projected event", private)
		}
	}
	replay, err := projectEvent(canonicalFormat("shirudo_telemetry"), []byte(strings.Replace(snapshot, "private-process-name", "another-private-name", 1)))
	if err != nil || event != replay {
		t.Fatalf("replay should be stable: %+v %v", replay, err)
	}
}

func TestHostWatchedWritesAndInvalidSnapshots(t *testing.T) {
	const fileSnapshot = `{
		"schema":1,"upatch":"kernel-obs","map":"file",
		"interval":{"since_unix_nano":"1795564800000000000","peek":false},
		"records":[{"mode":"rw","count":"2","first_seen_unix_nano":"1795564800000000000","last_seen_unix_nano":"1795564800000000000","path":"/private/observed/file"}]}`
	event, err := projectHostTelemetry([]byte(fileSnapshot))
	if err != nil || event.Rule != "shirudo:kernel-obs.file" || event.Severity != "medium" || event.Outcome != "observed" || event.Count != 2 || event.WindowSeconds != 1 {
		t.Fatalf("unexpected watched file projection: %+v %v", event, err)
	}
	for _, raw := range []string{
		strings.Replace(fileSnapshot, `"mode":"rw"`, `"mode":"r"`, 1),
		strings.Replace(fileSnapshot, `"peek":false`, `"peek":true`, 1),
		`{"schema":1,"upatch":"kernel-obs","map":"file","records":[]}`,
	} {
		if _, err := projectHostTelemetry([]byte(raw)); !errors.Is(err, errHostTelemetryNoSignal) {
			t.Fatalf("expected no matching observation, got %v", err)
		}
	}
	for _, raw := range []string{
		strings.Replace(fileSnapshot, `"schema":1`, `"schema":2`, 1),
		strings.Replace(fileSnapshot, `"map":"file"`, `"map":"dns"`, 1),
		strings.Replace(fileSnapshot, `"count":"2"`, `"count":"1000000001"`, 1),
		strings.Replace(fileSnapshot, `"first_seen_unix_nano":"1795564800000000000"`, `"first_seen_unix_nano":"1795564801000000000"`, 1),
		fileSnapshot + ` {}`,
	} {
		if _, err := projectHostTelemetry([]byte(raw)); err == nil || errors.Is(err, errHostTelemetryNoSignal) {
			t.Fatalf("expected invalid snapshot error, got %v", err)
		}
	}
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const hostFleetTestNode = `{
	"ak_name":"000B0123", "node_id":"private-node", "host_name":"private-host", "log":["private-check"],
	"status":"healthy", "trust":"untrusted", "failed_check":0, "loaded":"6",
	"set_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"generation":"1", "last_seq":9, "head_seq":null,
	"updated_at":"2026-11-27 06:08:26", "last_seen":"2026-11-27 06:08:14.123"
}`

const hostFleetTestExposure = `{
	"ak_name":"000B0123", "node_id":"private-node", "host_name":"private-host",
	"source":"kernel", "vuln_id":"CVE-2026-1234", "severity":"HIGH", "package":"private-package",
	"installed":"private-version", "fixed":"private-fixed", "exposure":"shielded",
	"binding":"verified", "sbom_stale":true, "upatch_id":"safe-upatch", "applied_seq":"3",
	"applied_op":"add", "next_seq":4, "next_op":"delete", "shield_link":"fixes", "next_shields":false
}`

const hostFleetTestSentinel = `{
	"ak_name":"000B0123", "source":"none", "vuln_id":"", "severity":"", "exposure":"unknown",
	"binding":"no_sbom", "sbom_stale":false, "shield_link":"none", "next_shields":false
}`

func TestProjectHostFleetMinimizesAndNormalizesUpstreamRows(t *testing.T) {
	raw := fmt.Sprintf(`{"assetId":12,"node":%s,"exposures":[%s]}`, hostFleetTestNode, hostFleetTestExposure)
	output, err := projectHostFleet([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("000b0123"))
	want := fmt.Sprintf(`{"observedAt":"2026-11-27T06:08:26Z","nodeRef":"%s","assetId":12,
		"fleet":{"status":"healthy","trust":"untrusted","lastSeen":"2026-11-27T06:08:14.123Z",
		"failedCheck":0,"loaded":6,"setSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"generation":1,"lastSeq":9},
		"exposures":[{"advisory":"CVE-2026-1234","source":"kernel","severity":"high","exposure":"shielded",
		"binding":"verified","sbomStale":true,"upatchId":"safe-upatch","appliedOperation":"add","nextOperation":"delete",
		"appliedSequence":3,"nextSequence":4,"shieldLink":"fixes","nextShields":false}]}`, hex.EncodeToString(digest[:]))
	var expected strings.Builder
	for _, line := range strings.Split(want, "\n") {
		expected.WriteString(strings.TrimSpace(line))
	}
	if string(output) != expected.String() {
		t.Fatalf("unexpected projected report: %s", output)
	}
}

func TestProjectHostFleetPreservesUnknownAndEmpty(t *testing.T) {
	for _, rows := range []string{"", hostFleetTestSentinel} {
		raw := fmt.Sprintf(`{"node":%s,"exposures":[%s]}`, hostFleetTestNode, rows)
		got, err := projectHostFleet([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if rows == "" && !strings.Contains(string(got), `"exposures":[]`) {
			t.Fatalf("missing upstream exposure data should stay empty: %s", got)
		}
		if rows != "" && !strings.Contains(string(got), `"advisory":"","source":"none","severity":"","exposure":"unknown"`) {
			t.Fatalf("upstream unknown sentinel should remain explicit: %s", got)
		}
	}
}

func TestProjectHostFleetBoundsAndBindsRows(t *testing.T) {
	exposures := make([]string, hostFleetExposureLimit+1)
	for i := range exposures {
		exposures[i] = hostFleetTestExposure
	}
	raw := fmt.Sprintf(`{"node":%s,"exposures":[%s]}`, hostFleetTestNode, strings.Join(exposures, ","))
	out, err := projectHostFleet([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Exposures []json.RawMessage `json:"exposures"`
		Truncated bool              `json:"exposuresTruncated"`
	}
	if err := json.Unmarshal(out, &got); err != nil || len(got.Exposures) != hostFleetExposureLimit || !got.Truncated {
		t.Fatalf("expected 64 rows and a truncation indicator, got %d, %t, %v", len(got.Exposures), got.Truncated, err)
	}
	exposures[len(exposures)-1] = strings.Replace(hostFleetTestExposure, "000B0123", "other-ak", 1)
	raw = fmt.Sprintf(`{"node":%s,"exposures":[%s]}`, hostFleetTestNode, strings.Join(exposures, ","))
	if out, err := projectHostFleet([]byte(raw)); out != nil || err == nil {
		t.Fatalf("a mismatched truncated row must fail: %s, %v", out, err)
	}
	exposures = append(exposures, hostFleetTestExposure)
	raw = fmt.Sprintf(`{"node":%s,"exposures":[%s]}`, hostFleetTestNode, strings.Join(exposures, ","))
	if out, err := projectHostFleet([]byte(raw)); out != nil || err == nil {
		t.Fatalf("more than 65 rows must fail: %s, %v", out, err)
	}
}

func TestProjectHostFleetRejectsMalformedOrAmbiguousRows(t *testing.T) {
	raw := fmt.Sprintf(`{"assetId":12,"node":%s,"exposures":[%s]}`, hostFleetTestNode, hostFleetTestExposure)
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"invalid asset", strings.Replace(raw, `"assetId":12`, `"assetId":0`, 1)},
		{"incorrect health check", strings.Replace(raw, `"failed_check":0`, `"failed_check":3`, 1)},
		{"time", strings.Replace(raw, "2026-11-27 06:08:26", "not-a-time", 1)},
		{"unexpected enum", strings.Replace(raw, `"shielded"`, `"fixed"`, 1)},
		{"arbitrary advisory", strings.Replace(raw, "CVE-2026-1234", "private/path", 1)},
		{"invalid sequence", strings.Replace(raw, `"next_seq":4`, `"next_seq":"-1"`, 1)},
		{"false future shield", strings.Replace(raw, `"next_shields":false`, `"next_shields":true`, 1)},
		{"mixed no-findings row", fmt.Sprintf(`{"node":%s,"exposures":[%s,%s]}`, hostFleetTestNode, hostFleetTestExposure, hostFleetTestSentinel)},
		{"unexpected top-level identifier", strings.Replace(raw, `"assetId":12`, `"workspace":3,"assetId":12`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := projectHostFleet([]byte(tc.input)); out != nil || err == nil {
				t.Fatalf("expected rejection: %s, %v", out, err)
			}
		})
	}
}

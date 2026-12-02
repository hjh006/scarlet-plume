package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

func main() {
	origin := flag.String("url", "", "fixed Scarlet Plume HTTPS origin")
	format := flag.String("format", "normalized", "normalized, wazuh, wazuh_context, pgaudit, host_status, host_telemetry, host_fleet or ai_artifact_scan")
	file := flag.String("file", "", "read a single input file instead of stdin")
	assetID := flag.Int64("asset-id", 0, "existing workspace asset for host protection or AI artifact scan")
	artifactKind := flag.String("artifact-kind", "", "independently selected AI artifact kind: model_weights or dataset")
	artifactSHA256 := flag.String("artifact-sha256", "", "independently recorded SHA-256 for the selected artifact")
	scannerID := flag.String("scanner-id", "", "independently approved scanner ID")
	projectOnly := flag.Bool("project-only", false, "emit projected AI artifact findings as JSON lines without sending them")
	local := flag.Bool("local", false, "allow local Docker app or loopback HTTP")
	flag.Parse()
	if flag.NArg() != 0 {
		stop("use -file to specify the input file")
	}
	inputFormat := canonicalFormat(*format)
	artifactScan := inputFormat == artifactScanFormat
	pin := artifactScanPin{Kind: *artifactKind, SHA256: *artifactSHA256, ScannerID: *scannerID}
	if artifactScan && !pin.valid() {
		stop("provide an independent artifact kind, SHA-256 and approved scanner ID")
	}
	if !artifactScan && (*projectOnly || *artifactKind != "" || *artifactSHA256 != "" || *scannerID != "") {
		stop("artifact pins and offline projection require -format ai_artifact_scan")
	}
	if *assetID < 0 || *assetID > 0 && inputFormat != "host_status" && inputFormat != "host_telemetry" && !artifactScan {
		stop("provide a positive asset ID for host protection or AI artifact scan")
	}
	var u *url.URL
	var token string
	var err error
	if !*projectOnly {
		u, err = url.Parse(*origin)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Scheme != "https" && (u.Scheme != "http" || !*local || !(u.Hostname() == "app" || u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())) {
			stop("provide a fixed HTTPS origin, or a local origin with -local")
		}
		token = os.Getenv("SCARLET_OPERATIONS_TOKEN")
		if token == "" || len(token) > 1024 || strings.ContainsAny(token, " \r\n\t") {
			stop("set SCARLET_OPERATIONS_TOKEN in the integration environment")
		}
	}
	var reader io.Reader = os.Stdin
	var opened *os.File
	if *file != "" {
		opened, err = os.Open(*file)
		if err != nil {
			stop("alert file is not readable")
		}
		defer opened.Close()
		reader = opened
	}
	maxBytes := 1 << 20
	if artifactScan {
		maxBytes = artifactScanMaxBytes
	}
	raw, err := io.ReadAll(io.LimitReader(reader, int64(maxBytes)+1))
	if err != nil || len(raw) > maxBytes {
		stop("alert exceeds source-side size limit")
	}
	var bodies [][]byte
	if artifactScan {
		var events []store.SecurityEventInput
		events, err = projectArtifactScan(raw, pin, *assetID, time.Now())
		if err == nil {
			for _, event := range events {
				var body []byte
				body, err = json.Marshal(event)
				if err != nil {
					break
				}
				bodies = append(bodies, body)
			}
		}
	} else if inputFormat == "host_fleet" {
		u.Path = "/api/v1/operations/host-protection/node-snapshots"
		var body []byte
		body, err = projectHostFleet(raw)
		bodies = append(bodies, body)
	} else {
		var event store.SecurityEventInput
		event, err = projectEvent(inputFormat, raw)
		if errors.Is(err, errHostNoAlert) || errors.Is(err, errHostTelemetryNoSignal) {
			fmt.Println("host protection input contains no reportable security event")
			return
		}
		if err == nil {
			if *assetID > 0 {
				event.AssetID = *assetID
			}
			var body []byte
			body, err = json.Marshal(event)
			bodies = append(bodies, body)
		}
	}
	if err != nil {
		stop("unsupported or incomplete source metadata")
	}
	if *projectOnly {
		for _, body := range bodies {
			if _, err := fmt.Fprintln(os.Stdout, string(body)); err != nil {
				stop("could not write projected findings")
			}
		}
		return
	}
	if len(bodies) == 0 {
		fmt.Println("report contains no positive findings")
		return
	}
	if inputFormat != "host_fleet" {
		u.Path = "/api/v1/operations/security-events"
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, body := range bodies {
		if err := deliverSecurityEvent(&client, u.String(), token, body); err != nil {
			stop(err.Error())
		}
	}
	fmt.Println("source metadata accepted")
}

func deliverSecurityEvent(client *http.Client, endpoint, token string, body []byte) error {
	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			cancel()
			return errors.New("integration endpoint is invalid")
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		response, err := client.Do(r)
		status := 0
		if err == nil {
			status = response.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
		}
		cancel()
		if status >= 200 && status < 300 {
			return nil
		}
		if status >= 400 && status < 500 && status != 429 {
			return errors.New("integration source or metadata was rejected")
		}
		if attempt < 2 {
			time.Sleep(time.Duration(200*(1<<attempt)) * time.Millisecond)
		}
	}
	return errors.New("event delivery failed; retain the original source alert for idempotent replay")
}
func stop(message string) { fmt.Fprintln(os.Stderr, message); os.Exit(1) }

func canonicalFormat(format string) string {
	switch format {
	case "shirudo_status":
		return "host_status"
	case "shirudo_telemetry":
		return "host_telemetry"
	case "shirudo_fleet":
		return "host_fleet"
	default:
		return format
	}
}

func projectEvent(format string, raw []byte) (store.SecurityEventInput, error) {
	if format == "host_status" {
		return projectHostStatus(raw)
	}
	if format == "host_telemetry" {
		return projectHostTelemetry(raw)
	}
	if format == "wazuh_context" || format == "pgaudit" {
		return projectDataEvent(format, raw)
	}
	if format == "normalized" {
		var event store.SecurityEventInput
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&event) != nil {
			return event, errors.New("invalid normalized event")
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return event, errors.New("multiple alerts")
		}
		return event, nil
	}
	if format != "wazuh" {
		return store.SecurityEventInput{}, errors.New("unsupported event format")
	}
	// Wazuh full_log, data, host/agent identity and free-text descriptions are
	// intentionally not projected into the platform's metadata-only contract.
	var alert struct {
		ID        string `json:"id"`
		Timestamp string `json:"timestamp"`
		Rule      struct {
			ID    json.RawMessage `json:"id"`
			Level int             `json:"level"`
		} `json:"rule"`
	}
	if json.Unmarshal(raw, &alert) != nil || alert.ID == "" || alert.Rule.Level < 0 || alert.Rule.Level > 16 {
		return store.SecurityEventInput{}, errors.New("invalid alert")
	}
	var rule string
	if json.Unmarshal(alert.Rule.ID, &rule) != nil {
		var number json.Number
		if json.Unmarshal(alert.Rule.ID, &number) != nil {
			return store.SecurityEventInput{}, errors.New("invalid rule")
		}
		if _, err := strconv.ParseInt(string(number), 10, 64); err != nil {
			return store.SecurityEventInput{}, err
		}
		rule = string(number)
	}
	var observed time.Time
	var err error
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700"} {
		observed, err = time.Parse(layout, alert.Timestamp)
		if err == nil {
			break
		}
	}
	if err != nil || rule == "" {
		return store.SecurityEventInput{}, errors.New("invalid alert identity or timestamp")
	}
	severity := "low"
	switch {
	case alert.Rule.Level >= 13:
		severity = "critical"
	case alert.Rule.Level >= 10:
		severity = "high"
	case alert.Rule.Level >= 7:
		severity = "medium"
	}
	return store.SecurityEventInput{EventID: alert.ID, ObservedAt: observed.UTC(), Outcome: "observed", Category: "custom", Rule: "wazuh:" + rule, Severity: severity, Count: 1, WindowSeconds: 1}, nil
}

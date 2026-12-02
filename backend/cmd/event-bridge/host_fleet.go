package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const hostFleetExposureLimit = 64

var (
	hostAdvisoryID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,255}$`)
	hostUpatchID   = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,254}$`)
)

// ClickHouse JSON quotes UInt64 values unless configured otherwise.
type hostUInt64 uint64

func (n *hostUInt64) UnmarshalJSON(raw []byte) error {
	var value json.Number
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	parsed, err := strconv.ParseUint(value.String(), 10, 64)
	if err != nil {
		return errors.New("invalid host protection integer")
	}
	*n = hostUInt64(parsed)
	return nil
}

type hostFleetReport struct {
	ObservedAt         time.Time           `json:"observedAt"`
	NodeRef            string              `json:"nodeRef"`
	AssetID            *int64              `json:"assetId,omitempty"`
	Fleet              hostFleetState      `json:"fleet"`
	Exposures          []hostFleetExposure `json:"exposures"`
	ExposuresTruncated bool                `json:"exposuresTruncated,omitempty"`
}

type hostFleetState struct {
	Status      string      `json:"status"`
	Trust       string      `json:"trust"`
	LastSeen    time.Time   `json:"lastSeen"`
	FailedCheck uint8       `json:"failedCheck"`
	Loaded      hostUInt64  `json:"loaded"`
	SetSHA256   string      `json:"setSha256,omitempty"`
	Generation  *hostUInt64 `json:"generation,omitempty"`
	LastSeq     *hostUInt64 `json:"lastSeq,omitempty"`
	HeadSeq     *hostUInt64 `json:"headSeq,omitempty"`
}

type hostFleetExposure struct {
	Advisory         string     `json:"advisory"`
	Source           string     `json:"source"`
	Severity         string     `json:"severity"`
	Exposure         string     `json:"exposure"`
	Binding          string     `json:"binding"`
	SBOMStale        bool       `json:"sbomStale"`
	UpatchID         string     `json:"upatchId,omitempty"`
	AppliedOperation string     `json:"appliedOperation,omitempty"`
	NextOperation    string     `json:"nextOperation,omitempty"`
	AppliedSequence  hostUInt64 `json:"appliedSequence,omitempty"`
	NextSequence     hostUInt64 `json:"nextSequence,omitempty"`
	ShieldLink       string     `json:"shieldLink,omitempty"`
	NextShields      bool       `json:"nextShields"`
}

func projectHostFleet(raw []byte) (json.RawMessage, error) {
	var input struct {
		Node      json.RawMessage   `json:"node"`
		Exposures []json.RawMessage `json:"exposures"`
		AssetID   *int64            `json:"assetId"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || len(input.Node) == 0 || input.Exposures == nil ||
		len(input.Exposures) > hostFleetExposureLimit+1 || (input.AssetID != nil && *input.AssetID <= 0) {
		return nil, errors.New("invalid host protection fleet envelope")
	}
	var trailing json.RawMessage
	if decoder.Decode(&trailing) != io.EOF {
		return nil, errors.New("multiple host protection fleet values")
	}

	var node struct {
		AKName      string      `json:"ak_name"`
		UpdatedAt   string      `json:"updated_at"`
		LastSeen    string      `json:"last_seen"`
		Status      string      `json:"status"`
		Trust       string      `json:"trust"`
		FailedCheck *uint8      `json:"failed_check"`
		Loaded      *hostUInt64 `json:"loaded"`
		SetSHA256   string      `json:"set_sha256"`
		Generation  *hostUInt64 `json:"generation"`
		LastSeq     *hostUInt64 `json:"last_seq"`
		HeadSeq     *hostUInt64 `json:"head_seq"`
	}
	if err := json.Unmarshal(input.Node, &node); err != nil || strings.TrimSpace(node.AKName) == "" ||
		len(node.AKName) > 255 || node.Loaded == nil || node.FailedCheck == nil ||
		!slices.Contains([]string{"untrusted", "enrolled"}, node.Trust) {
		return nil, errors.New("invalid host protection fleet node")
	}
	switch {
	case node.Status == "healthy" && *node.FailedCheck == 0,
		node.Status == "stale" && *node.FailedCheck == 2,
		node.Status == "unhealthy" && *node.FailedCheck >= 3 && *node.FailedCheck <= 7:
	default:
		return nil, errors.New("invalid host protection fleet node status")
	}
	observedAt, err := parseHostFleetTime(node.UpdatedAt)
	if err != nil {
		return nil, err
	}
	lastSeen, err := parseHostFleetTime(node.LastSeen)
	if err != nil {
		return nil, err
	}
	if node.SetSHA256 != "" {
		if _, err := hex.DecodeString(node.SetSHA256); err != nil || len(node.SetSHA256) != 2*sha256.Size {
			return nil, errors.New("invalid host protection fleet set digest")
		}
	}
	nodeDigest := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(node.AKName))))
	report := hostFleetReport{
		ObservedAt: observedAt,
		NodeRef:    hex.EncodeToString(nodeDigest[:]),
		AssetID:    input.AssetID,
		Fleet: hostFleetState{
			Status: node.Status, Trust: node.Trust, LastSeen: lastSeen, FailedCheck: *node.FailedCheck,
			Loaded: *node.Loaded, SetSHA256: strings.ToLower(node.SetSHA256), Generation: node.Generation,
			LastSeq: node.LastSeq, HeadSeq: node.HeadSeq,
		},
		Exposures:          make([]hostFleetExposure, 0, min(len(input.Exposures), hostFleetExposureLimit)),
		ExposuresTruncated: len(input.Exposures) > hostFleetExposureLimit,
	}
	for i, rawExposure := range input.Exposures {
		exposure, err := projectHostFleetExposure(rawExposure, node.AKName)
		if err != nil {
			return nil, err
		}
		if exposure.Source == "none" && len(input.Exposures) != 1 {
			return nil, errors.New("host protection no-findings row cannot accompany a finding")
		}
		if i < hostFleetExposureLimit {
			report.Exposures = append(report.Exposures, exposure)
		}
	}
	return json.Marshal(report)
}

func projectHostFleetExposure(raw json.RawMessage, akName string) (hostFleetExposure, error) {
	var row struct {
		AKName     string     `json:"ak_name"`
		Advisory   string     `json:"vuln_id"`
		Source     string     `json:"source"`
		Severity   string     `json:"severity"`
		Exposure   string     `json:"exposure"`
		Binding    string     `json:"binding"`
		SBOMStale  *bool      `json:"sbom_stale"`
		UpatchID   string     `json:"upatch_id"`
		AppliedSeq hostUInt64 `json:"applied_seq"`
		AppliedOp  string     `json:"applied_op"`
		NextSeq    hostUInt64 `json:"next_seq"`
		NextOp     string     `json:"next_op"`
		ShieldLink string     `json:"shield_link"`
		Shields    *bool      `json:"next_shields"`
	}
	if err := json.Unmarshal(raw, &row); err != nil || row.AKName != akName || row.SBOMStale == nil || row.Shields == nil ||
		!slices.Contains([]string{"verified", "declared", "root_mismatch", "no_sbom", "no_image"}, row.Binding) ||
		!slices.Contains([]string{"none", "fixes", "manual"}, row.ShieldLink) {
		return hostFleetExposure{}, errors.New("invalid host protection fleet exposure")
	}
	severity := strings.ToLower(strings.TrimSpace(row.Severity))
	switch row.Source {
	case "none":
		if row.Advisory != "" || severity != "" || row.UpatchID != "" ||
			(row.Exposure != "none" && row.Exposure != "unknown") {
			return hostFleetExposure{}, errors.New("invalid host protection no-findings row")
		}
	case "sbom", "kernel":
		if !hostAdvisoryID.MatchString(row.Advisory) ||
			!slices.Contains([]string{"shielded", "shield_pending", "shield_module_absent", "shield_excludes_node",
				"shield_withdrawn", "exposed_no_shield", "unknown"}, row.Exposure) {
			return hostFleetExposure{}, errors.New("invalid host protection finding")
		}
		if !slices.Contains([]string{"critical", "high", "medium", "low", "unknown"}, severity) {
			severity = "unknown"
		}
	default:
		return hostFleetExposure{}, errors.New("invalid host protection exposure source")
	}
	if (row.UpatchID != "" && (!hostUpatchID.MatchString(row.UpatchID) ||
		len(row.UpatchID)+strings.Count(row.UpatchID, ".") > 255)) ||
		(row.UpatchID == "" && (row.AppliedSeq != 0 || row.NextSeq != 0 || row.ShieldLink != "none")) ||
		!validHostOperation(row.AppliedSeq, row.AppliedOp) || !validHostOperation(row.NextSeq, row.NextOp) ||
		(*row.Shields && row.NextOp != "add") {
		return hostFleetExposure{}, errors.New("invalid host protection shield operation")
	}
	return hostFleetExposure{
		Advisory: row.Advisory, Source: row.Source, Severity: severity, Exposure: row.Exposure, Binding: row.Binding,
		SBOMStale: *row.SBOMStale, UpatchID: row.UpatchID, AppliedOperation: row.AppliedOp, NextOperation: row.NextOp,
		AppliedSequence: row.AppliedSeq, NextSequence: row.NextSeq, ShieldLink: row.ShieldLink, NextShields: *row.Shields,
	}, nil
}

func validHostOperation(sequence hostUInt64, operation string) bool {
	if sequence == 0 {
		return operation == ""
	}
	return operation == "add" || operation == "delete"
}

func parseHostFleetTime(raw string) (time.Time, error) {
	if value, err := time.Parse(time.RFC3339Nano, raw); err == nil && !value.IsZero() {
		return value.UTC(), nil
	}
	if value, err := time.ParseInLocation("2006-01-02 15:04:05", raw, time.UTC); err == nil && !value.IsZero() {
		return value, nil
	}
	return time.Time{}, errors.New("invalid host protection fleet timestamp")
}

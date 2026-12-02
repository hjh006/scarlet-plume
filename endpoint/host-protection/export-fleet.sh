#!/bin/sh
set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
    fail "Usage: $0 CLICKHOUSE_CONFIG AK_NAME SCARLET_HTTPS_ORIGIN [ASSET_ID]"
fi
ch_config=$1
ak_name=$2
scarlet_origin=$3
asset_id=${4:-}

[ -f "$ch_config" ] && [ -r "$ch_config" ] || fail "A readable ClickHouse client configuration is required."
case "$ak_name" in
    ''|*[!0123456789abcdefABCDEF]*) fail "The attestation key name must be hexadecimal." ;;
esac
[ "${#ak_name}" -eq 68 ] || fail "The attestation key name must be 68 hex characters."
case "$scarlet_origin" in
    *@*|*\?*|*\#*) fail "Provide a Scarlet HTTPS origin without credentials, query or fragment." ;;
    https://*) ;;
    *) fail "Provide a Scarlet HTTPS origin." ;;
esac

if [ "$#" -eq 4 ]; then
    case "$asset_id" in
        ''|0*|*[!0123456789]*) fail "The asset ID must be a positive integer." ;;
    esac
    [ "$asset_id" -gt 0 ] 2>/dev/null || fail "The asset ID exceeds the supported integer range."
fi

for dependency in clickhouse-client jq scarlet-event-bridge; do
    command -v "$dependency" >/dev/null 2>&1 || fail "Required command unavailable: $dependency"
done
[ -n "${SCARLET_OPERATIONS_TOKEN:-}" ] || fail "Set SCARLET_OPERATIONS_TOKEN in the integration environment."

work=$(mktemp -d "${TMPDIR:-/tmp}/scarlet-host-fleet.XXXXXXXX")
trap 'rm -r -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

query() (
    unset SCARLET_OPERATIONS_TOKEN
    clickhouse-client --config-file="$ch_config" --param_ak_name="$ak_name" --query="$1"
)

query "SELECT ak_name, toString(status) AS status, toString(trust) AS trust, failed_check,
              toString(loaded) AS loaded, set_sha256, toString(generation) AS generation,
              toString(last_seq) AS last_seq, toString(head_seq) AS head_seq,
              toString(toTimeZone(last_seen, 'UTC')) AS last_seen,
              toString(toTimeZone(updated_at, 'UTC')) AS updated_at
       FROM shirudo.node_status
       WHERE ak_name = {ak_name:String}
       LIMIT 2 FORMAT JSONEachRow" >"$work/nodes.jsonl" 2>"$work/query.err" ||
    fail "ClickHouse could not read the host protection node status."

jq -ces --arg ak_name "$ak_name" '
    if length == 1 and .[0].ak_name == $ak_name
    then .[0]
    else error("Expected exactly one host node for the configured key.")
    end
' "$work/nodes.jsonl" >"$work/node.json" 2>"$work/json.err" ||
    fail "The configured key did not match exactly one readable host node."

query "SELECT v.ak_name, v.vuln_id, toString(v.source) AS source, v.severity,
              toString(v.exposure) AS exposure, toString(v.binding) AS binding,
              toBool(v.sbom_stale) AS sbom_stale, v.upatch_id,
              toString(v.applied_seq) AS applied_seq, toString(v.applied_op) AS applied_op,
              toString(v.next_seq) AS next_seq, toString(v.next_op) AS next_op,
              toString(v.shield_link) AS shield_link, toBool(v.next_shields) AS next_shields
       FROM shirudo.node_vulns AS v
       WHERE v.ak_name = {ak_name:String}
       ORDER BY v.exposure DESC, v.vuln_id, v.source, v.package, v.installed, v.fixed, v.upatch_id,
                v.applied_seq, v.next_seq, v.severity, v.shield_link
       LIMIT 65 FORMAT JSONEachRow" >"$work/exposures.jsonl" 2>"$work/query.err" ||
    fail "ClickHouse could not read the host exposure rows."

report=$(jq -cne --slurpfile node "$work/node.json" --slurpfile exposures "$work/exposures.jsonl" '
    {node: $node[0], exposures: $exposures}
' 2>"$work/json.err") || fail "ClickHouse returned unreadable host exposure data."

if [ -n "$asset_id" ]; then
    # Preserve the exact bigint without routing it through jq's numeric precision.
    printf '{"assetId":%s,%s\n' "$asset_id" "${report#?}" >"$work/report.json"
else
    printf '%s\n' "$report" >"$work/report.json"
fi

scarlet-event-bridge -format host_fleet -url "$scarlet_origin" -file "$work/report.json"

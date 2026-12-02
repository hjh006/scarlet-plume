#!/bin/sh
exec /usr/bin/python3 -I - "$@" <<'PYTHON'
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


NATIVE = Path("/usr/bin/shirudo")
SEALED_NATIVE = Path("/run/shirudo/runtime/usr/bin/shirudo")
NATIVE_LAUNCHER = Path("/usr/local/bin/shirudo-runtime")
# Share the operator lock with previously installed versions.
WORK_ROOT = Path("/run/scarlet-shirudo")
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def hex_digest(value, length=64):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{%d}" % length, value) is not None


def safe_patch_name(value):
    return (isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", value)
            and len(value) + value.count(".") <= 255)


def trusted_program(program):
    canonical = program.resolve(strict=True)
    info = canonical.stat()
    require(stat.S_ISREG(info.st_mode) and os.access(canonical, os.X_OK), "The native host protection runtime is unavailable.")
    for component in (canonical, *canonical.parents, *program.parents):
        info = component.stat()
        require(info.st_uid == 0 and not info.st_mode & 0o022, "The native runtime must be on a root-owned system path.")
    return canonical


def trusted_sealed_native():
    mount = Path("/run/shirudo/runtime")
    mount_stat = mount.stat()
    require(mount.resolve(strict=True) == mount, "Unexpected path for the sealed native runtime.")
    require(stat.S_ISDIR(mount_stat.st_mode), "The native runtime mount is not a directory.")
    for directory in (mount, *mount.parents):
        info = directory.stat()
        require(info.st_uid == 0 and not info.st_mode & 0o022, "The runtime mount must have protected system ancestors.")
    major, minor = os.major(mount_stat.st_dev), os.minor(mount_stat.st_dev)
    ident = f"{major}:{minor}"
    records = []
    for record in Path("/proc/self/mountinfo").read_text().splitlines():
        before, sep, after = record.partition(" - ")
        fields, fs = before.split(), after.split()
        if sep and len(fields) >= 6 and len(fs) >= 3 and fields[4] == str(mount):
            records.append((fields, fs))
    require(len(records) == 1, "The exact native runtime mount could not be found.")
    fields, fs = records[0]
    require(fields[2] == ident and fields[3] == "/" and "ro" in fields[5].split(",") and "ro" in fs[2].split(","),
            "The native runtime is not mounted read-only from its own block device.")
    block = Path("/sys/dev/block") / ident
    require((block / "ro").read_text().strip() == "1" and (block / "dm/name").read_text().strip() == "shirudo-runtime",
            "The native runtime requires its protected block device.")
    mapper = trusted_program(Path("/usr/sbin/dmsetup"))
    table = subprocess.run([str(mapper), "table", "-j", str(major), "-m", str(minor)],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           check=True, text=True, env={"LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    segments = table.stdout.splitlines()
    require(len(segments) == 1 and segments[0].split()[2:3] == ["verity"], "The native runtime is not protected by dm-verity.")
    binary = SEALED_NATIVE.resolve(strict=True)
    require(binary == SEALED_NATIVE and stat.S_ISREG(binary.stat().st_mode) and os.access(binary, os.X_OK),
            "Unexpected native executable in the sealed runtime.")
    for component in (binary, binary.parent, binary.parent.parent):
        entry = component.stat()
        require(entry.st_dev == mount_stat.st_dev and not entry.st_mode & 0o022,
                "A runtime executable path escaped the sealed volume.")
    return binary


def trusted_native():
    if SEALED_NATIVE.exists():
        runtime = trusted_sealed_native()
        if NATIVE_LAUNCHER.exists():
            return trusted_program(NATIVE_LAUNCHER)
        return runtime
    return trusted_program(NATIVE)

def native_json(binary, *args):
    result = subprocess.run([str(binary), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True,
                            env={"LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    data = json.loads(result.stdout)
    require(isinstance(data, dict) and data.get("schema") == 1, "Unexpected native host protection JSON schema.")
    return data


def stage_artifact(source, destination, expected_hash):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(source, flags), "rb") as incoming:
        info = os.fstat(incoming.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_ARTIFACT_BYTES,
                "A nonempty regular signed artifact within the native size limit is required.")
        contents = incoming.read(MAX_ARTIFACT_BYTES + 1)
    require(len(contents) <= MAX_ARTIFACT_BYTES and hashlib.sha256(contents).hexdigest() == expected_hash,
            "The artifact does not match the reviewed SHA-256.")
    with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "wb") as outgoing:
        outgoing.write(contents)


def current_state(binary, version_id, chain, patch_name):
    data = native_json(binary, "status", "--json")
    tpm = data.get("tpm")
    loaded = data.get("upatches_loaded")
    require(data.get("status") == "ok" and data.get("version_id") == version_id and
            all(data.get(field) is True for field in ("is_target", "lsm_attached", "keyring_present", "keyring_serial_matches"))
            and isinstance(tpm, dict) and tpm.get("chain") == chain
            and all(tpm.get(field) is True for field in ("reachable", "register_bound", "register_anchored", "chain_matches_eventlog"))
            and hex_digest(tpm.get("nv_name"), 68) and isinstance(loaded, list)
            and all(isinstance(row, dict) for row in loaded),
            "The target build, enforcement, measured register or loaded state could not be confirmed.")
    return tpm, [row for row in loaded if row.get("name") == patch_name]


def matches_payload(rows, payload):
    return (len(rows) == 1 and rows[0].get("status") == "success"
            and rows[0].get("payload_sha256") == payload and isinstance(rows[0].get("location"), str)
            and rows[0]["location"] not in ("", "java"))


def operate(arguments):
    require(len(arguments) in (5, 7) and arguments[0] in ("apply", "withdraw"),
            "Usage: operate-shield.sh apply|withdraw ARTIFACT ARTIFACT_SHA256 VERSION_ID EXPECT_CHAIN [PATCH_NAME PAYLOAD_SHA256]")
    require(sys.platform == "linux" and os.geteuid() == 0,
            "Run on an enrolled Linux target using an existing authorized native operator session.")
    phase, artifact, artifact_hash, version_id, before_chain, *approval = arguments
    for digest in (artifact_hash, version_id, before_chain, *approval[1:]):
        require(hex_digest(digest), "Provide each reviewed digest as 64 hexadecimal characters.")
    artifact_hash, version_id, before_chain = artifact_hash.lower(), version_id.lower(), before_chain.lower()
    verb = {"apply": "load", "withdraw": "unload"}[phase]
    binary = trusted_native()
    os.umask(0o077)
    WORK_ROOT.mkdir(mode=0o700, exist_ok=True)
    work_info = WORK_ROOT.lstat()
    require(stat.S_ISDIR(work_info.st_mode) and work_info.st_uid == 0 and stat.S_IMODE(work_info.st_mode) == 0o700,
            "The operator lock directory must be private and root-owned.")

    lock = os.open(WORK_ROOT / "operator.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock, "rb"), tempfile.TemporaryDirectory(dir=WORK_ROOT) as work:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Another local Scarlet host protection operation is running.") from None
        staged = Path(work) / "reviewed.upatch"
        stage_artifact(artifact, staged, artifact_hash)
        info = native_json(binary, "upatch", "info", "--json", str(staged))
        patch_name = info.get("name")
        payload = info.get("payload_sha256" if phase == "apply" else "unload_payload_sha256")
        require(info.get("type") == verb and info.get("payload_type") == "bpf" and
                safe_patch_name(patch_name) and info.get("signed_name") == patch_name and hex_digest(payload) and
                isinstance(info.get("signature_len"), int) and info["signature_len"] > 0,
                "The artifact must name one signed BPF shield of the requested action type.")
        payload = payload.lower()
        require(not approval or (patch_name == approval[0] and payload == approval[1].lower()),
                "The artifact does not match the reviewed patch name and payload.")
        tpm_before, loaded_before = current_state(binary, version_id, before_chain, patch_name)
        require(not loaded_before if phase == "apply" else matches_payload(loaded_before, payload),
                "The starting loaded state does not match the reviewed action.")

        # BPF operation digest and chain fold follow the native protocol
        # described in THIRD_PARTY_NOTICES.
        tag = b"shirudo-upatch" if phase == "apply" else b"shirudo-unload"
        event = hashlib.sha256(tag + b"\0" + bytes.fromhex(payload) + patch_name.encode("ascii")).digest()
        after_chain = hashlib.sha256(bytes.fromhex(before_chain) + event).hexdigest()
        try:
            report = native_json(binary, "upatch", verb, "--expect-chain=" + before_chain,
                                 "--expect-version-id=" + version_id, "--report=-", str(staged))
            patch = report.get("upatch")
            tpm_report = report.get("tpm")
            require(report.get("op") == "upatch_" + verb and report.get("result") == "ok" and
                    report.get("category") == "ok" and report.get("phase") == "done" and
                    isinstance(patch, dict) and patch.get("name") == patch_name and patch.get("payload_sha256") == payload and
                    isinstance(tpm_report, dict) and tpm_report.get("chain_after") == after_chain,
                    "The native report did not confirm exactly the reviewed transition.")
            tpm_after, loaded_after = current_state(binary, version_id, after_chain, patch_name)
            require(tpm_after["nv_name"] == tpm_before["nv_name"] and
                    (matches_payload(loaded_after, payload) if phase == "apply" else not loaded_after),
                    "The measured loaded state after the native command could not be confirmed.")
        except (Refused, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
            print("The native command was attempted. Outcome pending local review before any retry.", file=sys.stderr)
            return 2

        print(json.dumps({"state": "locally_confirmed", "phase": phase, "patchName": patch_name,
                          "artifactSha256": artifact_hash, "payloadSha256": payload,
                          "versionId": version_id, "chainBefore": before_chain, "chainAfter": after_chain}))
        return 0


if __name__ == "__main__":
    try:
        sys.exit(operate(sys.argv[1:]))
    except Refused as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Host protection preflight could not complete.", file=sys.stderr)
        sys.exit(1)
PYTHON

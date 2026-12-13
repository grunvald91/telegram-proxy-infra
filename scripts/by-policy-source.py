#!/usr/bin/env python3
"""Read the current, digest-pinned DE personal DNS policy without mutating DE."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

spec = importlib.util.spec_from_file_location(
    "de_personal", Path(__file__).with_name("mnebydns-google-de-personal.py"),
)
de = importlib.util.module_from_spec(spec)
spec.loader.exec_module(de)

HOST = re.compile(r"(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+")
DIGEST = re.compile(r"[0-9a-f]{64}")
BY_PILOT = {"*.googlevideo.com", "www.youtube.com", "youtubei.googleapis.com"}


def validate(raw, expected, *, require_by=True):
    digest = hashlib.sha256(raw).hexdigest()
    if not DIGEST.fullmatch(expected) or digest != expected:
        raise ValueError("personal_policy_digest_mismatch")
    rules = json.loads(raw)
    if not isinstance(rules, list) or not 1 <= len(rules) <= 30000:
        raise ValueError("invalid_personal_policy_size")
    if any(not isinstance(rule, str) or len(rule) > 253 or not HOST.fullmatch(rule)
           for rule in rules):
        raise ValueError("invalid_personal_policy_rule")
    existing = set(rules)
    if not require_by:
        return digest, len(existing)
    wildcard = tuple(rule[1:] for rule in rules if rule.startswith("*."))
    for name in BY_PILOT:
        if name in existing or (not name.startswith("*.") and name.endswith(wildcard)):
            continue
        raise ValueError("personal_policy_missing_existing_by_coverage")
    return digest, len(existing)


def read_source(service=None, *, inspect_legacy=False):
    service = service or de.SERVICE
    if service not in ("mnebydns-personal-dot-private", "mnebydns-personal-dot"):
        raise ValueError("unapproved_personal_service")
    if inspect_legacy and service != "mnebydns-personal-dot":
        raise ValueError("not_legacy_service")
    c = de.inspect(service)
    if not c["State"]["Running"]:
        raise ValueError("personal_dns_source_not_running")
    env = de.records(c["Config"])
    active = Path(env[de.POLICY_KEY])
    if active.parent != Path(de.MOUNT) or not re.fullmatch(r"policy[\w.-]*\.json", active.name):
        raise ValueError("unexpected_personal_policy_path")
    mounts = [mount for mount in c["Mounts"] if mount["Destination"] == de.MOUNT]
    if len(mounts) != 1 or mounts[0]["Type"] != "bind" or mounts[0]["RW"]:
        raise ValueError("unexpected_personal_policy_mount")
    base = Path(mounts[0]["Source"])
    if base == Path("/etc/mnebydns") or not base.is_relative_to("/etc/mnebydns") or base.resolve() != base:
        raise ValueError("unexpected_personal_policy_mount_path")
    with os.fdopen(os.open(base / active.name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        meta = os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid not in (0, 1001) or meta.st_mode & 0o022:
            raise ValueError("unsafe_personal_policy_file")
        raw = f.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError("personal_policy_too_large")
    digest, count = validate(raw, env[de.HASH_KEY], require_by=not inspect_legacy)
    latest = de.inspect(service)
    if latest["Id"] != c["Id"] or not latest["State"]["Running"]:
        raise ValueError("personal_dns_source_changed")
    return raw, digest, count


def encode_snapshot(raw, digest, *, inspect_legacy=False):
    """Preserve the exact verified controller policy bytes; no filtered copy."""
    import base64
    validate(raw, digest, require_by=not inspect_legacy)
    return json.dumps({"sha256": digest, "policy": base64.b64encode(raw).decode("ascii")},
                      separators=(",", ":")).encode("ascii") + b"\n"


def decode_snapshot(blob, expected):
    import base64
    if len(blob)>700000:
        raise ValueError("shared_snapshot_too_large")
    bundle=json.loads(blob)
    if not isinstance(bundle,dict) or set(bundle)!={"sha256","policy"} or bundle["sha256"]!=expected:
        raise ValueError("shared_snapshot_identity_mismatch")
    raw=base64.b64decode(bundle["policy"],validate=True)
    digest,count=validate(raw,expected)
    return raw,digest,count


if __name__ == "__main__":
    args=sys.argv[1:]
    # Only the pre-update comparison may observe missing BY pilot routes.
    # Exports for BY and all post-update readbacks remain strict.
    if args==["--export-to-protected-transport","--inspect-legacy"]:
        raw,digest,_=read_source("mnebydns-personal-dot",inspect_legacy=True)
        sys.stdout.buffer.write(encode_snapshot(raw,digest,inspect_legacy=True))
        raise SystemExit(0)
    service=None
    if args==["--export-to-protected-transport","--legacy"]:
        service="mnebydns-personal-dot"
        args=args[:1]
    raw,digest,count=read_source(service)
    if args==["--export-to-protected-transport"]:
        sys.stdout.buffer.write(encode_snapshot(raw,digest))
    elif not args:
        print(f"BY_SHARED_SOURCE_RULES={count}")
        print(f"BY_SHARED_SOURCE_SHA256={digest}")
    else:
        raise SystemExit(2)

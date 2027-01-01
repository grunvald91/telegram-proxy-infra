#!/usr/bin/env python3
"""Install only independently approved PUBLIC enrollment trust on a clean replacement.

Reuse Nodekit's existing signed challenge handler and public-key staging guards.
No controller private key, enrollment private key, DB mutation or publication.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# Copied only by the GitHub workflow from the current reviewed checkout.
import clean_stage as clean
from fi_enrollment_ssh import enrollment_identity
from fi_public_enrollment_stage import (StageError, check_host, protected_dir, protected_read,
    verified_spki, parse_ssh_pub, write_once, authorized_key, sha)

TRUST_FIELDS = {"schema_version", "node_id", "stage_hostname", "node_public_sha256",
                "controller_public_spki", "controller_public_sha256", "enrollment_ssh_public",
                "enrollment_ssh_sha256", "approved_for_enrollment_stage", "subscriber_publication_allowed"}


def validate_trust(target: dict, trust: dict) -> tuple[bytes, str]:
    clean.validate_target(target)
    if not isinstance(trust, dict) or set(trust) != TRUST_FIELDS or type(trust["schema_version"]) is not int or trust["schema_version"] != 1:
        raise StageError("Unexpected trust schema")
    if trust["node_id"] != target["node_id"] or trust["stage_hostname"] != target["stage_hostname"]:
        raise StageError("Trust record differs from approved new target")
    enrollment_identity(trust["node_id"], trust["stage_hostname"])
    if trust["approved_for_enrollment_stage"] is not True or trust["subscriber_publication_allowed"] is not False:
        raise StageError("Explicit public-only enrollment approval required")
    for key in ("node_public_sha256", "controller_public_sha256", "enrollment_ssh_sha256"):
        if not isinstance(trust[key], str) or not clean.SHA.fullmatch(trust[key]):
            raise StageError("Missing independent public identity pin")
    value = trust["controller_public_spki"]
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9+/]{59}=", value):
        raise StageError("Noncanonical controller public SPKI")
    controller = base64.b64decode(value, validate=True)
    if base64.b64encode(controller).decode() != value:
        raise StageError("Noncanonical controller public SPKI")
    verified_spki(controller, trust["controller_public_sha256"])
    key = trust["enrollment_ssh_public"]
    if not isinstance(key, str) or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", key):
        raise StageError("Expected plain dedicated Ed25519 enrollment public key")
    parsed = parse_ssh_pub(key.encode("ascii"))
    if hashlib.sha256(base64.b64decode(parsed, validate=True)).hexdigest() != trust["enrollment_ssh_sha256"]:
        raise StageError("Independently pinned enrollment SSH public key mismatch")
    if controller[-32:] == base64.b64decode(parsed, validate=True)[-32:]:
        raise StageError("Signing and SSH delivery identities must be distinct")
    if trust["node_public_sha256"] == trust["controller_public_sha256"]:
        raise StageError("Controller and node identities must be distinct")
    return controller, parsed


def forced_line(trust: dict, key_b64: str) -> bytes:
    node, host = enrollment_identity(trust["node_id"], trust["stage_hostname"])
    for pin in (trust["node_public_sha256"], trust["controller_public_sha256"]):
        if not isinstance(pin, str) or not clean.SHA.fullmatch(pin):
            raise StageError("Unsafe fingerprint")
    parse_ssh_pub(("ssh-ed25519 " + key_b64).encode())
    command = ("/usr/bin/python3 /opt/mnebyvpn-nodekit/replacement-enrollment.py"
               f" --node-id {node} --replacement-host {host}"
               f" --expected-identity-sha256 {trust['node_public_sha256']}"
               f" --expected-controller-sha256 {trust['controller_public_sha256']}")
    return (f'restrict,command="{command}" ssh-ed25519 {key_b64} nodekit-{node}-enrollment\n').encode("ascii")


RUNTIME_FILES = ("clean_stage.py", "enrollment_stage.py", "fi_enrollment_ssh.py",
                 "fi_public_enrollment_stage.py", "install_components.py",
                 "fi_awg_production_policy.py", "awg_lifecycle.py", "awg_peer_grants.py",
                 "replacement_awg_policy.py", "replacement_awg_runtime.py",
                 "replacement_awg_grants.py", "replacement_awg_service.py", "replacement_awg_egress.py",
                 "replacement_awg_guard.py", "replacement_awg_units.py", "replacement_awg_activation.py",
                 "replacement_awg_delivery.py", "replacement_awg_customer_delivery.py", "replacement_awg_synthetic_profile.py")


def install_runtime(bundle: Path, app: Path, *, install: bool):
    """Keep reviewed runtime source in an isolated private import path."""
    manifest = json.loads(protected_read(bundle / "runtime-manifest.json", 4096),
                          object_pairs_hook=clean.no_duplicates)
    if type(manifest) is not dict or set(manifest) != set(RUNTIME_FILES):
        raise StageError("Incomplete replacement runtime bundle")
    verified = {}
    for name in RUNTIME_FILES:
        data = protected_read(bundle / name, 200000)
        if (not isinstance(manifest[name], str) or not clean.SHA.fullmatch(manifest[name])
                or sha(data) != manifest[name]):
            raise StageError("Replacement runtime source hash mismatch")
        verified[name] = data
    protected_dir(app, private=False, create=install)
    directory = app / "replacement-runtime"
    protected_dir(directory, create=install)
    for name, data in verified.items():
        write_once(directory / name, data, install=install)


def stage(target: dict, trust: dict, node: Path, app: Path, ssh_dir: Path,
          handler_source: Path, handler_sha: str, *, install: bool, runtime_bundle: Path | None = None):
    controller, ssh_key = validate_trust(target, trust)
    protected_dir(node.parent)
    protected_dir(node)
    protected_dir(node / "identity")
    if node.name != target["node_id"]:
        raise StageError("Wrong local node directory")
    manifest = json.loads(protected_read(node / "manifest.json", 10000), object_pairs_hook=clean.no_duplicates)
    if (manifest.get("node_id") != target["node_id"] or manifest.get("advertise_host") != target["stage_hostname"] or
            manifest.get("state") != "testing" or manifest.get("registration_enabled") is not False or
            manifest.get("activation_enabled") is not False):
        raise StageError("Only unpublished staged replacement may receive enrollment trust")
    node_pub = verified_spki(protected_read(node / "identity/node-public.spki", 100), trust["node_public_sha256"])
    if node_pub[-32:] == base64.b64decode(ssh_key, validate=True)[-32:]:
        raise StageError("Node identity cannot be its controller SSH key")
    handler = protected_read(handler_source, 100000)
    if not clean.SHA.fullmatch(handler_sha) or sha(handler) != handler_sha:
        raise StageError("Enrollment handler differs from reviewed GitHub source")
    protected_dir(app, private=False, create=install)
    if runtime_bundle is not None:
        install_runtime(runtime_bundle, app, install=install)
        from replacement_awg_units import install_units
        install_units(node.name, install=install)
    # Never modify an existing differing key or handler. The forced-command
    # entry is last, after both durable code and trusted public SPKI exist.
    write_once(app / "replacement-enrollment.py", handler, install=install)
    write_once(node / "controller-access.spki", controller, install=install)
    # Retain the reviewed public inventory and trust for subsequent runtime
    # admission; SSH upload directories are ephemeral. Never overwrite pins.
    for filename, record in (("replacement-target.json", target), ("replacement-trust.json", trust)):
        write_once(node / filename, (json.dumps(record, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii"), install=install)
    authorized_key(ssh_dir, forced_line(trust, ssh_key), ssh_key, install=install)
    return {"node_id": node.name, "public_enrollment_trust_staged": True,
            "db_enrollment_started": False, "subscriber_publication": False}


def load_trust(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
        raise StageError("Invalid reviewed trust record")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=clean.no_duplicates)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", required=True, type=Path)
    p.add_argument("--trust", required=True, type=Path)
    p.add_argument("--handler", type=Path)
    p.add_argument("--handler-sha256")
    p.add_argument("--mode", choices=("plan", "stage", "check"), default="plan")
    a = p.parse_args()
    try:
        target = clean.read_target(a.target)
        trust = load_trust(a.trust)
        validate_trust(target, trust)
        if a.mode == "plan":
            print("REPLACEMENT_PUBLIC_TRUST_RECORD_VALID=true")
        else:
            if not a.handler or not a.handler_sha256:
                raise StageError("Handler source and exact reviewed hash required")
            check_host(target["ssh_ipv4"])
            clean.validate_private_bundle(a.handler.parent)
            report = stage(target, trust, clean.STATE_ROOT / target["node_id"],
                           Path("/opt/mnebyvpn-nodekit"), Path("/root/.ssh"),
                           a.handler, a.handler_sha256, install=a.mode == "stage", runtime_bundle=a.handler.parent)
            print(json.dumps(report, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, UnicodeError, subprocess.SubprocessError):
        print("REPLACEMENT_PUBLIC_TRUST_BLOCKED=true", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Prepare a new, isolated replacement from reviewed Nodekit sources only.

A successful run installs *inactive* component candidates. It never enrolls,
changes DNS, copies a live server, issues credentials or releases subscribers.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

STATE_ROOT = Path("/var/lib/mnebyvpn-nodekit")
PROTECTED = {"89.125.90.101", "188.120.254.223", "217.11.167.91"}
NODE_ID = re.compile(r"rebuild-(fi|de)-[a-z0-9]{4,16}\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
AWG_NAMES = ("awg", "awg-quick", "amneziawg-go")
STAGE_FILES = (
    "nodekit.py", "identity.py", "install_components.py", "vpn_stage.py",
    "provision_node.py", "amneziawg_artifacts.py", "amneziawg_stage.py",
    "awg_lifecycle.py", "fi_awg_production_policy.py", "awg_peer_grants.py",
    "install_awg_watchdog.py", "dns_proxy_stage.py", "telemt_stage.py",
)

class RecoveryError(ValueError):
    pass


def validate_target(obj: dict) -> dict:
    fields = {"schema_version", "country", "node_id", "ssh_ipv4", "stage_hostname", "host_key_fingerprint", "awg_pool", "approved_for_staging", "subscriber_publication_allowed"}
    if type(obj) is not dict or set(obj) != fields or type(obj["schema_version"]) is not int or obj["schema_version"] != 1:
        raise RecoveryError("Unexpected target schema")
    node = obj["node_id"]
    if not isinstance(node, str) or not NODE_ID.fullmatch(node) or obj["country"] != node.split("-")[1]:
        raise RecoveryError("New, country-scoped replacement node ID required")
    if obj["stage_hostname"] != node + ".mnebyvpn.site":
        raise RecoveryError("Use a distinct staging hostname; never the existing public endpoint")
    ip = obj["ssh_ipv4"]
    if not isinstance(ip, str):
        raise RecoveryError("Invalid target IP")
    addr = ipaddress.IPv4Address(ip)
    if str(addr) != ip or not addr.is_global or ip in PROTECTED:
        raise RecoveryError("Old production or nonpublic IP forbidden")
    pool=obj["awg_pool"]
    if not isinstance(pool,str):
        raise RecoveryError("Reviewed replacement AWG pool required")
    net=ipaddress.IPv4Network(pool, strict=True)
    if str(net)!=pool or net.prefixlen!=24 or not net.subnet_of(ipaddress.IPv4Network("10.73.0.0/16")) or net.overlaps(ipaddress.IPv4Network("10.73.91.0/24")):
        raise RecoveryError("Replacement AWG pool overlaps legacy or is outside reviewed range")
    fingerprint = obj["host_key_fingerprint"]
    if not isinstance(fingerprint, str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint):
        raise RecoveryError("Independently supplied Ed25519 host key fingerprint required")
    if obj["approved_for_staging"] is not True or obj["subscriber_publication_allowed"] is not False:
        raise RecoveryError("Explicit staging-only approval required")
    return obj


def read_target(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
        raise RecoveryError("Invalid reviewed target file")
    return validate_target(json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates))


def validate_inventory(directory: Path, selected: Path):
    if directory.is_symlink() or not directory.is_dir() or selected.parent.resolve() != directory.resolve():
        raise RecoveryError("Selected target must belong to the reviewed inventory")
    seen = {field: set() for field in ("node_id", "ssh_ipv4", "awg_pool", "stage_hostname", "host_key_fingerprint")}
    found = False
    for path in sorted(directory.glob("*.json")):
        if path.name.endswith((".enrollment.json",".awg-delivery.json",".awg-customer.json",".dns-review.json",".snapshot-delivery.json")):
            continue
        target = read_target(path)
        if path.name != target["node_id"] + ".json":
            raise RecoveryError("Target filename does not match node ID")
        found |= path == selected
        for field, values in seen.items():
            if target[field] in values:
                raise RecoveryError("Duplicate reviewed target " + field)
            values.add(target[field])
    if not found:
        raise RecoveryError("Selected target missing from reviewed inventory")


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RecoveryError("Duplicate target field")
        result[key] = value
    return result


def spec(target: dict) -> dict:
    validate_target(target)
    return {"schema_version": 1, "node_id": target["node_id"], "role": "combined",
            "services": ["dns", "vpn", "sni-proxy", "tunnel"], "advertise_host": target["stage_hostname"],
            "listeners": {"dot_tcp": 853, "vpn_tcp": 2053, "sni_tcp": 443, "tunnel_udp": 51820}}


def sha(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise RecoveryError("Missing regular reviewed artifact")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_bundle(bundle: Path, manifest: dict) -> dict:
    if not isinstance(manifest, dict) or set(manifest) != set(STAGE_FILES) | set(AWG_NAMES):
        raise RecoveryError("Unexpected bundle manifest")
    for name, expected in manifest.items():
        if not isinstance(expected, str) or not SHA.fullmatch(expected) or sha(bundle / name) != expected:
            raise RecoveryError("Bundle integrity check failed: " + name)
    return {name: manifest[name] for name in AWG_NAMES}


def steps(target: dict, bundle: Path, spec_path: Path, hashes: dict) -> list[list[str]]:
    validate_target(target)
    if set(hashes) != set(AWG_NAMES) or not all(isinstance(h, str) and SHA.fullmatch(h) for h in hashes.values()):
        raise RecoveryError("Missing verified AWG binary SHA-256s")
    node, ip, host = (target[k] for k in ("node_id", "ssh_ipv4", "stage_hostname"))
    base = ["--node-id", node]
    awg = [flag for name in AWG_NAMES for flag in ("--" + name + "-sha256", hashes[name])]
    def call(name, *args):
        return [sys.executable, str(bundle / name), *args]
    return [
        call("provision_node.py", "--source-dir", str(bundle), "--spec", str(spec_path)),
        call("amneziawg_artifacts.py", *base, "--bundle", str(bundle), *awg),
        call("amneziawg_stage.py", *base, *awg, "--replacement-pool", target["awg_pool"]),
        call("awg_lifecycle.py", *base, "--mode", "install"),
        call("install_awg_watchdog.py", *base),
        call("dns_proxy_stage.py", *base, "--external-ipv4", ip, "--dns-host", host),
        call("telemt_stage.py", *base, "--host", host, "--mode", "stage"),
        call("telemt_stage.py", *base, "--host", host, "--mode", "inspect"),
        call("awg_lifecycle.py", *base, "--mode", "inspect"),
    ]


def validate_private_bundle(bundle: Path):
    if os.geteuid() != 0 or bundle.is_symlink() or bundle.stat().st_uid != 0 or bundle.stat().st_mode & 0o077:
        raise RecoveryError("Root-owned private upload directory required")


def execute(target: dict, bundle: Path, manifest: dict, *, runner=subprocess.run):
    validate_target(target)
    validate_private_bundle(bundle)
    hashes = validate_bundle(bundle, manifest)
    # A fresh pinned server must not already have old production listeners or
    # unrelated Nodekit state. This does not promise the provider image is clean.
    controlled = STATE_ROOT
    if controlled.is_symlink() or (controlled.exists() and (not controlled.is_dir() or any(p.name != target["node_id"] for p in controlled.iterdir()))):
        raise RecoveryError("Existing unrelated Nodekit state; refuse to stage")
    interfaces = runner(["ip", "-j", "-4", "addr", "show"], check=True, capture_output=True, text=True, timeout=8)
    addresses = {info.get("local") for iface in json.loads(interfaces.stdout) for info in iface.get("addr_info", [])}
    if addresses & PROTECTED or target["ssh_ipv4"] not in addresses:
        raise RecoveryError("Target IPv4 not present or production address detected")
    units = runner(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"], check=True, capture_output=True, text=True, timeout=15)
    if re.search(r"(?:^|\s)(?:mnebyvpn|mnebydns|telemt|mtproxy|mtg|xray|coredns|nginx)(?:[-@.][^\s]*)?\.service(?:\s|$)", units.stdout, re.M):
        raise RecoveryError("An active application is already present; no overwrite")
    spec_path = bundle / "private-spec.json"
    if spec_path.exists() or spec_path.is_symlink():
        raise RecoveryError("Spec already exists in ephemeral upload")
    fd = os.open(spec_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(spec(target), out, sort_keys=True)
    for call in steps(target, bundle, spec_path, hashes):
        runner(call, check=True, timeout=900)
    return {"stage": "inactive_components_prepared", "subscriber_publication": False,
            "production_ready": False, "enrollment": False, "dns_cutover": False}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True, type=Path)
    ap.add_argument("--inventory", type=Path)
    ap.add_argument("--bundle", type=Path)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--mode", choices=("plan", "stage"), default="plan")
    args = ap.parse_args()
    try:
        target = read_target(args.target)
        if args.mode == "plan":
            if args.inventory is not None:
                validate_inventory(args.inventory, args.target)
            print(json.dumps(spec(target), sort_keys=True))
        else:
            if args.bundle is None or args.manifest is None:
                raise RecoveryError("Bundle and manifest required")
            manifest = json.loads(args.manifest.read_text(), object_pairs_hook=no_duplicates)
            print(json.dumps(execute(target, args.bundle, manifest), sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print("CLEAN_RECOVERY_BLOCKED=true", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())

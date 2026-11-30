#!/usr/bin/env python3
"""Generate a regional wildcard CSR on the unpublished VPS, not the controller.

Only public CSR and fingerprints leave this module. The key stays in an
immutable private candidate directory. No CA requests, DNS writes, active
TLS changes or network activation. Reentry never silently rotates a key.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

import nodekit
import provision_node
import tls_stage

ROOT = tls_stage.ROOT
DEST = "acme-local-candidate"
KEY = "privkey.pem"
CSR = "request.csr.pem"
MANIFEST = "manifest.json"
OPENSSL = "/usr/bin/openssl"


class LocalCSRError(ValueError):
    pass


def require_root():
    if os.geteuid() != 0:
        raise LocalCSRError("Root required")


def private_dir(path):
    if not path.is_absolute() or path.resolve() != path:
        raise LocalCSRError("Noncanonical private directory")
    meta = path.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid()
            or meta.st_mode & 0o077):
        raise LocalCSRError("Unsafe private directory")


def private_read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        meta = os.fstat(source.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_nlink != 1 or meta.st_mode & 0o077
                or not 1 <= meta.st_size <= limit):
            raise LocalCSRError("Unsafe private file")
        data = source.read(limit + 1)
        if len(data) != meta.st_size:
            raise LocalCSRError("Changed private file")
        return data


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def command(*args, data=None):
    try:
        done = subprocess.run([OPENSSL, *args], input=data, capture_output=True,
                              check=True, timeout=20,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise LocalCSRError("Local cryptographic operation failed") from None
    return done


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path, limit):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise LocalCSRError("Duplicate JSON field")
            obj[key] = value
        return obj
    value = json.loads(private_read(path, limit), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise LocalCSRError("Expected private JSON object")
    return value


def validate_public_csr(csr, host):
    if (not isinstance(csr, bytes) or not 1 <= len(csr) <= 32768
            or not tls_stage.COUNTRY_HOST.fullmatch(host)
            or not re.fullmatch(rb"-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+"
                                rb"-----END CERTIFICATE REQUEST-----\r?\n?", csr)):
        raise LocalCSRError("Unexpected CSR encoding or hostname")
    verified = command("req", "-verify", "-noout", data=csr)
    # OpenSSL versions differ in message wording and output stream.
    # Older req -verify may return zero for an invalid signature, so
    # require an explicit success line in addition to command exit status.
    lines = (verified.stdout + b"\n" + verified.stderr).splitlines()
    messages = [line.strip().lower() for line in lines if line.strip()]
    if messages not in ([b"certificate request self-signature verify ok"],
                        [b"verify ok"]):
        raise LocalCSRError("CSR signature not verified")
    # OpenSSL under C locale renders the generated SAN on one line.
    # Require exactly the two expected DNS entries; refuse other types.
    details = command("req", "-noout", "-text", data=csr).stdout.decode("ascii")
    san = re.findall(r"(?m)^\s*X509v3 Subject Alternative Name:\s*\n[ \t]+([^\n]+)$",
                     details)
    if len(san) != 1 or sorted(san[0].strip().split(", ")) != sorted(
            ["DNS:" + host, "DNS:*." + host]):
        raise LocalCSRError("CSR SAN mismatch")
    subject = command("req", "-noout", "-subject", "-nameopt", "RFC2253",
                      data=csr).stdout.strip()
    if subject not in (("subject=CN=" + host).encode(),
                        ("subject= CN=" + host).encode()):
        raise LocalCSRError("CSR subject mismatch")
    public_csr_pem = command("req", "-pubkey", "-noout", data=csr).stdout
    public_csr = command("pkey", "-pubin", "-outform", "DER", data=public_csr_pem).stdout
    # P-256 SubjectPublicKeyInfo is fixed at 91 bytes and starts with
    # id-ecPublicKey + prime256v1, rejecting other algorithms and curves.
    if (len(public_csr) != 91 or not public_csr.startswith(bytes.fromhex(
            "3059301306072a8648ce3d020106082a8648ce3d03010703420004"))):
        raise LocalCSRError("Unexpected CSR algorithm")
    return sha(public_csr)


def validate_pair(key, csr, host):
    if not re.fullmatch(rb"-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+"
                        rb"-----END PRIVATE KEY-----\r?\n?", key):
        raise LocalCSRError("Unexpected key encoding")
    fingerprint = validate_public_csr(csr, host)
    command("pkey", "-check", "-noout", data=key)
    public_key = command("pkey", "-pubout", "-outform", "DER", data=key).stdout
    if not hmac.compare_digest(sha(public_key), fingerprint):
        raise LocalCSRError("CSR key mismatch")
    return fingerprint


def inspect(destination, identity):
    private_dir(destination)
    if set(p.name for p in destination.iterdir()) != {KEY, CSR, MANIFEST}:
        raise LocalCSRError("Incomplete or unexpected candidate directory")
    key = private_read(destination / KEY, 12000)
    csr = private_read(destination / CSR, 32768)
    fingerprint = validate_pair(key, csr, identity["hostname"])
    expected = dict(identity, csr_sha256=sha(csr), public_key_sha256=fingerprint)
    if read_json(destination / MANIFEST, 4096) != expected:
        raise LocalCSRError("Candidate receipt differs from key or reviewed spec")
    return dict(expected, status="CSR_READY", csr_pem=csr.decode("ascii"),
                private_key_exported=False, activation_enabled=False, published=False)


def prepare(spec_path, root=ROOT):
    require_root()
    spec = nodekit.validate_spec(read_json(Path(spec_path), 16384))
    host = spec["advertise_host"]
    if not tls_stage.COUNTRY_HOST.fullmatch(host) or "dns" not in spec["services"]:
        raise LocalCSRError("Approved regional DNS hostname required")
    root = Path(root)
    private_dir(root)
    node = root / spec["node_id"]
    private_dir(node)
    spec_sha = provision_node.spec_digest(spec)
    stage = read_json(node / "manifest.json", 10000)
    if (stage.get("node_id") != spec["node_id"] or stage.get("advertise_host") != host
            or stage.get("spec_sha256") != spec_sha or stage.get("state") != "testing"
            or stage.get("registration_enabled") is not False
            or stage.get("activation_enabled") is not False):
        raise LocalCSRError("Only an identical unpublished staged node is allowed")
    identity = {"schema_version": 1, "node_id": spec["node_id"],
                "hostname": host, "spec_sha256": spec_sha,
                "key_algorithm": "ECDSA-P256"}
    destination = node / DEST
    if destination.exists() or destination.is_symlink():
        # A previous process may have crashed after promotion but before
        # directory fsync. Make the winner durable before exporting its CSR.
        fsync_dir(node)
        return inspect(destination, identity)
    temporary = Path(tempfile.mkdtemp(prefix=".acme-candidate-", dir=node))
    try:
        key = command("genpkey", "-algorithm", "EC", "-pkeyopt",
                      "ec_paramgen_curve:P-256").stdout
        write_new(temporary / KEY, key)
        csr = command("req", "-new", "-config", "/dev/null", "-key", str(temporary / KEY),
                      "-subj", "/CN=" + host,
                      "-addext", "subjectAltName=DNS:" + host + ",DNS:*." + host,
                      "-sha256").stdout
        fingerprint = validate_pair(key, csr, host)
        write_new(temporary / CSR, csr)
        receipt = dict(identity, csr_sha256=sha(csr), public_key_sha256=fingerprint)
        write_new(temporary / MANIFEST, json.dumps(receipt, sort_keys=True).encode())
        fsync_dir(temporary)
        try:
            nodekit._promote_stage_noreplace(temporary, destination)
        except FileExistsError:
            # Concurrent winner must be validated rather than overwritten.
            fsync_dir(node)
            return inspect(destination, identity)
        fsync_dir(node)
        return inspect(destination, identity)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--stage-root", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args.spec, args.stage_root), sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("nodekit_local_csr_blocked=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

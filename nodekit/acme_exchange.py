#!/usr/bin/env python3
"""Fixed-command, pinned-SSH exchange for a staged Nodekit ACME candidate.

No credentials are transmitted in the JSON protocol. Only a public CSR
and a staging certificate cross the channel. This is not a deployment
or a renewal service, and never modifies active TLS or installs a key.
"""
from __future__ import annotations

import base64
import secrets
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

if __name__ == "__main__":
    # Isolated Python deliberately ignores script-directory imports.
    install = Path("/opt/mnebyvpn-nodekit/acme-runtime")
    if (Path(__file__) != install / "acme_exchange.py" or install.resolve() != install
            or os.geteuid() != 0 or install.stat().st_uid != 0
            or install.stat().st_mode & 0o022):
        raise SystemExit(2)
    for path in install.iterdir():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SystemExit(2)
    sys.path.insert(0, str(install))

import acme_local_csr as local
import fleet_host_trust as trust
import fleet_plan
import nodekit
import provision_node
import tls_stage

REMOTE = "/usr/bin/python3 -IB /opt/mnebyvpn-nodekit/acme-runtime/acme_exchange.py --remote"
# Python -I excludes the script directory; the remote launcher adds only
# its fixed, root-controlled installation directory before importing code.
MAX_MESSAGE = 100000
DEST = "acme-staging-certificate"
HEX = re.compile(r"[0-9a-f]{64}\Z")
GENERATION = re.compile(r"[0-9a-f]{32}\Z")


class ExchangeError(ValueError):
    pass


def strict_json(data):
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_MESSAGE:
        raise ExchangeError("Invalid message size")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ExchangeError("Duplicate message field")
            result[key] = value
        return result
    value = json.loads(data, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ExchangeError("Expected message object")
    return value


def encoded(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > MAX_MESSAGE:
        raise ExchangeError("Oversized message")
    return raw


def hex_digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def identity_for(spec, pin):
    if not hex_digest(pin):
        raise ExchangeError("Independent Nodekit identity pin required")
    return {"node_id": spec["node_id"], "hostname": spec["advertise_host"],
            "spec_sha256": provision_node.spec_digest(spec),
            "node_identity_sha256": pin}


def verify_node_identity(root, spec, pin):
    local.private_dir(root)
    node = root / spec["node_id"]
    local.private_dir(node)
    local.private_dir(node / "identity")
    pub = local.private_read(node / "identity" / "node-public.spki", 256)
    if (len(pub) != 44 or not pub.startswith(bytes.fromhex("302a300506032b6570032100"))
            or not hmac.compare_digest(local.sha(pub), pin)):
        raise ExchangeError("Local Nodekit identity mismatch")
    return node


def verify_csr_receipt(receipt, spec, pin):
    expected = identity_for(spec, pin)
    if (not isinstance(receipt, dict) or set(receipt) != set(expected) | {
            "schema_version", "key_algorithm", "csr_sha256", "public_key_sha256",
            "status", "csr_pem", "private_key_exported", "activation_enabled", "published"}
            or any(receipt.get(k) != v for k, v in expected.items())
            or type(receipt["schema_version"]) is not int or receipt["schema_version"] != 1
            or receipt["status"] != "CSR_READY" or receipt["key_algorithm"] != "ECDSA-P256"
            or any(receipt[k] is not False for k in (
                "private_key_exported", "activation_enabled", "published"))
            or not isinstance(receipt["csr_pem"], str)
            or not hex_digest(receipt["csr_sha256"])
            or not hex_digest(receipt["public_key_sha256"])):
        raise ExchangeError("Unexpected CSR receipt")
    csr = receipt["csr_pem"].encode("ascii")
    if (local.sha(csr) != receipt["csr_sha256"]
            or local.validate_public_csr(csr, spec["advertise_host"]) != receipt["public_key_sha256"]):
        raise ExchangeError("CSR receipt hash or public key mismatch")
    return csr


def verify_certificate(pem, receipt, spec, pin):
    """Candidate-only cryptographic/name/time checks; NOT CA trust."""
    from datetime import datetime, timezone
    verify_csr_receipt(receipt, spec, pin)
    if not isinstance(pem, bytes) or not 1 <= len(pem) <= 50000:
        raise ExchangeError("Invalid staging certificate")
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+"
                        rb"-----END CERTIFICATE-----", pem)
    if not blocks or len(blocks) > 8 or b"".join(pem.split()) != b"".join(b"".join(blocks).split()):
        raise ExchangeError("Only certificate PEM blocks are permitted")
    for block in blocks:
        local.command("x509", "-noout", data=block + b"\n")
    leaf = blocks[0] + b"\n"
    host = spec["advertise_host"]
    san = local.command("x509", "-noout", "-ext", "subjectAltName", data=leaf).stdout.decode("ascii")
    lines = san.strip().splitlines()
    if (len(lines) != 2 or lines[0].strip() not in (
            "X509v3 Subject Alternative Name:", "X509v3 Subject Alternative Name: critical")
            or sorted(lines[1].strip().split(", ")) != sorted(["DNS:" + host, "DNS:*." + host])):
        raise ExchangeError("Certificate SAN mismatch")
    public_pem = local.command("x509", "-pubkey", "-noout", data=leaf).stdout
    public_der = local.command("pkey", "-pubin", "-outform", "DER", data=public_pem).stdout
    if local.sha(public_der) != receipt["public_key_sha256"]:
        raise ExchangeError("Certificate key differs from local CSR")
    local.command("x509", "-noout", "-checkend", str(tls_stage.MIN_REMAINING_SECONDS), data=leaf)
    earliest, _ = certificate_times(leaf)
    if earliest > int(datetime.now(timezone.utc).timestamp()):
        raise ExchangeError("Certificate is not yet valid")
    return local.sha(pem)


def certificate_times(pem):
    """Return exact UTC notBefore/notAfter seconds, not a CA trust check."""
    from datetime import datetime, timezone
    lines = local.command("x509", "-noout", "-dates", data=pem).stdout.decode("ascii").splitlines()
    if len(lines) != 2:
        raise ExchangeError("Unexpected certificate validity")
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    times = []
    for line, prefix in zip(lines, ("notBefore", "notAfter")):
        match = re.fullmatch(prefix + r"=([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4}) GMT", line)
        if match is None:
            raise ExchangeError("Unexpected certificate validity")
        month, day, hour, minute, second, year = match.groups()
        if month not in months:
            raise ExchangeError("Unexpected certificate month")
        times.append(int(datetime(int(year), months.index(month)+1, int(day), int(hour),
                                  int(minute), int(second), tzinfo=timezone.utc).timestamp()))
    if times[1] <= times[0]:
        raise ExchangeError("Invalid certificate validity interval")
    return tuple(times)


def generation_path(node, generation):
    if generation is None:
        return node / DEST
    if not isinstance(generation, str) or not GENERATION.fullmatch(generation):
        raise ExchangeError("Invalid staging generation")
    return node / (DEST + "-" + generation)


def certificate_receipt(spec, pin, csr_receipt, pem, generation=None):
    generation_path(Path("."), generation)
    fingerprint = verify_certificate(pem, csr_receipt, spec, pin)
    report = dict(identity_for(spec, pin), schema_version=1,
                csr_sha256=csr_receipt["csr_sha256"], certificate_sha256=fingerprint,
                status="STAGING_CERTIFICATE_STORED", environment="staging",
                production_certificate=False, activation_enabled=False, published=False)
    if generation is not None:
        report["generation"] = generation
    return report


def store_candidate(node, spec, pin, csr_receipt, pem, generation=None):
    expected = certificate_receipt(spec, pin, csr_receipt, pem, generation)
    dest = generation_path(node, generation)
    def inspect():
        local.private_dir(dest)
        if set(p.name for p in dest.iterdir()) != {"fullchain.pem", "manifest.json"}:
            raise ExchangeError("Unexpected staging certificate files")
        if (local.private_read(dest / "fullchain.pem", 50000) != pem
                or local.read_json(dest / "manifest.json", 4096) != expected):
            raise ExchangeError("Existing staging certificate differs")
        local.fsync_dir(node)
        return expected
    if dest.exists() or dest.is_symlink():
        return inspect()
    tmp = Path(tempfile.mkdtemp(prefix=".acme-staging-cert-", dir=node))
    try:
        local.write_new(tmp / "fullchain.pem", pem)
        local.write_new(tmp / "manifest.json", encoded(expected))
        local.fsync_dir(tmp)
        try:
            nodekit._promote_stage_noreplace(tmp, dest)
        except FileExistsError:
            pass
        return inspect()
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def proof_message(request, receipt):
    return b"MNEBYVPN nodekit ACME exchange v1\n" + encoded({
        "request_sha256": local.sha(encoded(request)),
        "receipt_sha256": local.sha(encoded(receipt)),
    })


def sign_receipt(node, request, receipt):
    identity = node / "identity"
    private = identity / "node-private.pk8"
    local.private_read(private, 256)
    pub = local.private_read(identity / "node-public.spki", 256)
    derived = local.command("pkey", "-inform", "DER", "-in", str(private),
                            "-pubout", "-outform", "DER").stdout
    if derived != pub:
        raise ExchangeError("Node identity key pair mismatch")
    with tempfile.TemporaryDirectory(prefix=".acme-proof-", dir=node) as tmp:
        message = Path(tmp) / "message"
        local.write_new(message, proof_message(request, receipt))
        signature = local.command("pkeyutl", "-sign", "-rawin", "-keyform", "DER",
                                  "-inkey", str(private), "-in", str(message)).stdout
    if len(signature) != 64:
        raise ExchangeError("Unexpected identity signature")
    return {"receipt": receipt, "public_spki": base64.b64encode(pub).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii")}


def verify_envelope(reply, request, pin):
    if (not isinstance(reply, dict) or set(reply) != {"receipt", "public_spki", "signature"}
            or not isinstance(reply["receipt"], dict)
            or not isinstance(reply["public_spki"], str) or len(reply["public_spki"]) != 60
            or not isinstance(reply["signature"], str) or len(reply["signature"]) != 88):
        raise ExchangeError("Invalid signed exchange envelope")
    pub = base64.b64decode(reply["public_spki"], validate=True)
    signature = base64.b64decode(reply["signature"], validate=True)
    if (len(pub) != 44 or len(signature) != 64
            or not pub.startswith(bytes.fromhex("302a300506032b6570032100"))
            or not hmac.compare_digest(local.sha(pub), pin)):
        raise ExchangeError("Unexpected signed node identity")
    with tempfile.TemporaryDirectory(prefix="acme-proof-") as tmp:
        root = Path(tmp)
        local.write_new(root / "public.der", pub)
        local.write_new(root / "signature", signature)
        local.write_new(root / "message", proof_message(request, reply["receipt"]))
        local.command("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                      "-inkey", str(root / "public.der"), "-sigfile", str(root / "signature"),
                      "-in", str(root / "message"))
    return reply["receipt"]


def production_approval(node, spec, pin):
    approval = local.read_json(node / "production-acme-approval.json", 4096)
    expected = dict(identity_for(spec, pin), schema_version=1,
                    production_issuance_allowed=True, activation_enabled=False)
    if encoded(approval) != encoded(expected):
        raise ExchangeError("Explicit local production approval required")


def remote(request, root=local.ROOT):
    local.require_root()
    if not isinstance(request, dict) or request.get("action") not in ("csr", "stage", "production-csr", "production-stage"):
        raise ExchangeError("Unknown exchange action")
    action = request["action"]
    fields = {"action", "spec", "node_identity_sha256", "nonce"}
    if action in ("stage", "production-stage"):
        fields |= {"csr_sha256", "certificate_pem"}
        if action == "stage" and "generation" in request:
            fields.add("generation")
            if request["generation"] is None:
                raise ExchangeError("Missing staging generation")
            generation_path(Path("."), request["generation"])
    if set(request) != fields or not hex_digest(request["nonce"]):
        raise ExchangeError("Unexpected exchange request")
    spec = nodekit.validate_spec(request["spec"])
    pin = request["node_identity_sha256"]
    identity_for(spec, pin)
    node = verify_node_identity(Path(root), spec, pin)
    if action.startswith("production-"):
        production_approval(node, spec, pin)
    # No externally supplied filenames. Reuse local generation guard.
    with tempfile.TemporaryDirectory(prefix=".acme-exchange-", dir=node) as tmp:
        path = Path(tmp) / "spec.json"
        local.write_new(path, encoded(spec))
        if action != "csr" and not (node / local.DEST).is_dir():
            raise ExchangeError("No existing local CSR candidate")
        receipt = dict(local.prepare(path, root), node_identity_sha256=pin)
    verify_csr_receipt(receipt, spec, pin)
    if action in ("csr", "production-csr"):
        return sign_receipt(node, request, receipt)
    if request["csr_sha256"] != receipt["csr_sha256"] or not isinstance(request["certificate_pem"], str):
        raise ExchangeError("Certificate does not address the current CSR")
    if action == "production-stage":
        import acme_tls_install as tls
        pem = request["certificate_pem"].encode("ascii")
        expected = production_receipt(spec, pin, receipt, pem)
        stored = tls.prepare(root, spec, pin, pem)
        if (stored.get("status") != "TRUSTED_TLS_PREPARED"
                or stored.get("generation") != expected["certificate_sha256"]
                or stored.get("leaf_sha256") != expected["leaf_sha256"]
                or stored.get("published") is not False):
            raise ExchangeError("Production preparation not confirmed")
        return sign_receipt(node, request, expected)
    stored = store_candidate(node, spec, pin, receipt, request["certificate_pem"].encode("ascii"),
                             request.get("generation"))
    return sign_receipt(node, request, stored)


def ssh_exchange(entry, private_key, request, *, pin_root=trust.ROOT, runner=subprocess.run):
    trust.check_controller()
    country = entry["country_code"].lower()
    node = entry["node_id"]
    ip = entry["ssh_ipv4"]
    trust.check_identity(country, node, ip)
    # Only existing registry pins, never keyscan/TOFU here.
    pin_root = Path(pin_root)
    if not pin_root.is_absolute() or pin_root.resolve() != pin_root:
        raise ExchangeError("Canonical controller host-key registry required")
    trust._private_directory(pin_root)
    known = pin_root / (country + "-" + node + ".known_hosts")
    trust._read_pin(known, ip)
    key = Path(private_key)
    if not key.is_absolute() or key.resolve() != key:
        raise ExchangeError("Canonical controller SSH credential required")
    trust._private_directory(key.parent)
    meta = key.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
            or meta.st_nlink != 1 or meta.st_mode & 0o077 or not 1 <= meta.st_size <= 32768):
        raise ExchangeError("Unsafe SSH credential")
    args = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-p", "22",
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + str(known), "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
            "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
            "-o", "ProxyCommand=none", "-o", "ConnectTimeout=10",
            "-i", str(key), "root@" + ip, REMOTE]
    try:
        output = runner(args, input=encoded(request), capture_output=True,
                        timeout=180, check=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise ExchangeError("Pinned SSH exchange not confirmed") from None
    return strict_json(output.stdout)


def collect(country, fleet_root, private_key, *, exchange=ssh_exchange):
    entry, spec = fleet_plan.inventory(fleet_root, country)
    pin = entry["expected_identity_public_sha256"]
    identity_for(spec, pin)
    request = {"action": "csr", "spec": spec, "node_identity_sha256": pin,
               "nonce": secrets.token_hex(32)}
    reply = verify_envelope(exchange(entry, private_key, request), request, pin)
    verify_csr_receipt(reply, spec, pin)
    return reply


def deliver(country, fleet_root, private_key, receipt, issuance, *, exchange=ssh_exchange,
            generation=None):
    entry, spec = fleet_plan.inventory(fleet_root, country)
    pin = entry["expected_identity_public_sha256"]
    verify_csr_receipt(receipt, spec, pin)
    if (not isinstance(issuance, dict) or issuance.get("status") != "STAGING_CERTIFICATE_READY"
            or issuance.get("environment") != "staging" or issuance.get("production_certificate") is not False
            or issuance.get("published") is not False or issuance.get("activation_enabled") is not False):
        raise ExchangeError("Only completed staging issuance may be exchanged")
    pem = issuance.get("certificate_pem")
    expected = certificate_receipt(spec, pin, receipt, pem, generation)
    if issuance.get("certificate_sha256") != expected["certificate_sha256"]:
        raise ExchangeError("Issuance certificate digest mismatch")
    request = {"action": "stage", "spec": spec,
               "node_identity_sha256": pin, "csr_sha256": receipt["csr_sha256"],
               "certificate_pem": pem.decode("ascii"), "nonce": secrets.token_hex(32)}
    if generation is not None:
        request["generation"] = generation
    reply = verify_envelope(exchange(entry, private_key, request), request, pin)
    if reply != expected:
        raise ExchangeError("Unexpected remote certificate receipt")
    return reply


def collect_production(country, fleet_root, private_key, *, exchange=ssh_exchange):
    entry, spec = fleet_plan.inventory(fleet_root, country)
    pin = entry["expected_identity_public_sha256"]
    identity_for(spec, pin)
    request = {"action": "production-csr", "spec": spec, "node_identity_sha256": pin,
               "nonce": secrets.token_hex(32)}
    reply = verify_envelope(exchange(entry, private_key, request), request, pin)
    verify_csr_receipt(reply, spec, pin)
    return reply


def production_receipt(spec, pin, csr_receipt, pem):
    import acme_tls_install as tls
    fingerprint = verify_certificate(pem, csr_receipt, spec, pin)
    leaf = tls.verify_public_chain(pem, spec["advertise_host"])
    return dict(identity_for(spec, pin), schema_version=1,
                csr_sha256=csr_receipt["csr_sha256"], certificate_sha256=fingerprint,
                leaf_sha256=leaf, status="PRODUCTION_CERTIFICATE_PREPARED",
                environment="production", production_certificate=True,
                activation_enabled=False, published=False)


def deliver_production(country, fleet_root, private_key, receipt, issuance, *, exchange=ssh_exchange):
    entry, spec = fleet_plan.inventory(fleet_root, country)
    pin = entry["expected_identity_public_sha256"]
    if (not isinstance(issuance, dict) or issuance.get("status") != "PRODUCTION_CERTIFICATE_READY"
            or issuance.get("environment") != "production"
            or issuance.get("production_certificate") is not True
            or issuance.get("published") is not False or issuance.get("activation_enabled") is not False):
        raise ExchangeError("Only completed production issuance may be prepared")
    pem = issuance.get("certificate_pem")
    expected = production_receipt(spec, pin, receipt, pem)
    if issuance.get("certificate_sha256") != expected["certificate_sha256"]:
        raise ExchangeError("Production issuance digest mismatch")
    request = {"action": "production-stage", "spec": spec, "node_identity_sha256": pin,
               "csr_sha256": receipt["csr_sha256"], "certificate_pem": pem.decode("ascii"),
               "nonce": secrets.token_hex(32)}
    reply = verify_envelope(exchange(entry, private_key, request), request, pin)
    if encoded(reply) != encoded(expected):
        raise ExchangeError("Unexpected signed production receipt")
    return reply

def main():
    if sys.argv[1:] != ["--remote"]:
        return 2
    try:
        data = sys.stdin.buffer.read(MAX_MESSAGE + 1)
        print(encoded(remote(strict_json(data))).decode("ascii"))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("nodekit_acme_exchange_blocked=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

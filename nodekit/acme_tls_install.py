"""Atomic selection of a verified regional TLS bundle on an unpublished VPS.

No CA account, SSH transport, systemd invocation or production publication.
The trusted future service integration must load both files from the same
immutable generation, reload only authorized services, and verify actual
TLS/DNS behavior before acknowledging. Never point legacy Certbot at this
store. An interrupted transaction rolls back before any new activation.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile

import acme_exchange as exchange
import acme_local_csr as local
import dns_writer as writer
import nodekit
import tls_stage

STORE = "wildcard-tls"
CURRENT = "current"
PENDING = "switch.json"
CAFILE = Path("/etc/ssl/certs/ca-certificates.crt")


class InstallError(ValueError):
    pass


def read_json_optional(path):
    try:
        return local.read_json(path, 16384)
    except FileNotFoundError:
        return None


def atomic_json(path, value):
    tmp = path.parent / (".journal-" + secrets.token_hex(12))
    try:
        local.write_new(tmp, exchange.encoded(value))
        os.replace(tmp, path)
        local.fsync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def split_chain(pem):
    if not isinstance(pem, bytes) or not 1 <= len(pem) <= 50000:
        raise InstallError("Invalid production certificate PEM")
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+"
                        rb"-----END CERTIFICATE-----", pem)
    if not 2 <= len(blocks) <= 8 or b"".join(pem.split()) != b"".join(b"".join(blocks).split()):
        raise InstallError("Complete public certificate chain required")
    return [block + b"\n" for block in blocks]


def verify_public_chain(pem, host):
    """Use only the system trust bundle; no trust anchor from the input."""
    blocks = split_chain(pem)
    with tempfile.TemporaryDirectory(prefix="nodekit-chain-") as tmp:
        path = Path(tmp)
        local.write_new(path / "leaf.pem", blocks[0])
        local.write_new(path / "issuers.pem", b"".join(blocks[1:]))
        # Require a chain for TLS server use, both the base domain and a
        # representative one-label personal DNS name. Exact SANs are
        # independently checked by exchange.verify_certificate.
        for name in (host, "aaaaaaaaaaaa." + host):
            local.command("verify", "-purpose", "sslserver", "-verify_hostname", name,
                          "-CAfile", str(CAFILE), "-no-CApath", "-no-CAstore",
                          "-untrusted", str(path / "issuers.pem"), str(path / "leaf.pem"))
    return local.sha(local.command("x509", "-outform", "DER", data=blocks[0]).stdout)


def approved_node(root, spec, pin):
    local.require_root()
    spec = nodekit.validate_spec(spec)
    identity = exchange.identity_for(spec, pin)
    if not tls_stage.COUNTRY_HOST.fullmatch(identity["hostname"]) or "dns" not in spec["services"]:
        raise InstallError("Approved country DNS node required")
    node = exchange.verify_node_identity(Path(root), spec, pin)
    manifest = local.read_json(node / "manifest.json", 10000)
    if (manifest.get("node_id") != identity["node_id"]
            or manifest.get("advertise_host") != identity["hostname"]
            or manifest.get("spec_sha256") != identity["spec_sha256"]
            or manifest.get("state") != "testing"
            or manifest.get("activation_enabled") is not False
            or manifest.get("registration_enabled") is not False):
        raise InstallError("Only identical unpublished testing node allowed")
    return node, identity


def local_csr(node, identity, pin):
    csr_identity = {"schema_version": 1, "node_id": identity["node_id"],
                    "hostname": identity["hostname"], "spec_sha256": identity["spec_sha256"],
                    "key_algorithm": "ECDSA-P256"}
    return dict(local.inspect(node / local.DEST, csr_identity), node_identity_sha256=pin)


def prepare(root, spec, pin, pem):
    """Verify local key/CSR and CA chain; store a new immutable pair.

    Must be called by trusted local integration after authenticated receipt
    from the production CA path. That integration is not implemented here.
    Does not consume or move any staging certificate file.
    """
    node, identity = approved_node(root, spec, pin)
    key_dir = node / local.DEST
    csr = local_csr(node, identity, pin)
    key = local.private_read(key_dir / local.KEY, 12000)
    fingerprint = exchange.verify_certificate(pem, csr, spec, pin)
    leaf_sha = verify_public_chain(pem, identity["hostname"])
    if local.validate_pair(key, csr["csr_pem"].encode("ascii"),
                           identity["hostname"]) != csr["public_key_sha256"]:
        raise InstallError("Candidate key changed before preparation")
    start, end = exchange.certificate_times(pem)
    record = dict(identity, schema_version=1, environment="production",
                  certificate_sha256=fingerprint, leaf_sha256=leaf_sha,
                  csr_sha256=csr["csr_sha256"], public_key_sha256=csr["public_key_sha256"],
                  not_before=start, not_after=end)
    store = node / STORE
    store.mkdir(mode=0o700, exist_ok=True)
    local.private_dir(store)
    generations = store / "generations"
    generations.mkdir(mode=0o700, exist_ok=True)
    local.private_dir(generations)
    local.fsync_dir(node)
    local.fsync_dir(store)
    dest = generations / fingerprint
    with writer.locked(store) as fd:
        if fd is None:
            return {"status": "WAIT_TLS_LOCK", "published": False}
        if dest.exists() or dest.is_symlink():
            if inspect_bundle(store, fingerprint, identity) != record:
                raise InstallError("Existing TLS generation differs")
        else:
            tmp = Path(tempfile.mkdtemp(prefix=".tls-", dir=generations))
            try:
                local.write_new(tmp / "privkey.pem", key)
                local.write_new(tmp / "fullchain.pem", pem)
                local.write_new(tmp / "manifest.json", exchange.encoded(record))
                local.fsync_dir(tmp)
                nodekit._promote_stage_noreplace(tmp, dest)
                local.fsync_dir(generations)
            finally:
                if tmp.exists():
                    shutil.rmtree(tmp)
            if inspect_bundle(store, fingerprint, identity) != record:
                raise InstallError("Stored TLS generation differs")
        # Recovery after a crash between promotion and directory fsync.
        local.fsync_dir(generations)
        return {"status": "TRUSTED_TLS_PREPARED", "generation": fingerprint,
                "leaf_sha256": leaf_sha, "published": False}


def inspect_bundle(store, generation, identity):
    if not exchange.hex_digest(generation):
        raise InstallError("Invalid TLS generation")
    directory = store / "generations" / generation
    local.private_dir(store / "generations")
    local.private_dir(directory)
    if set(p.name for p in directory.iterdir()) != {"privkey.pem", "fullchain.pem", "manifest.json"}:
        raise InstallError("Unexpected TLS generation files")
    record = local.read_json(directory / "manifest.json", 16384)
    if (set(record) != set(identity) | {"schema_version", "environment",
            "certificate_sha256", "leaf_sha256", "csr_sha256", "public_key_sha256",
            "not_before", "not_after"} or any(record.get(k) != v for k, v in identity.items())
            or type(record["schema_version"]) is not int or record["schema_version"] != 1
            or record["environment"] != "production"
            or record["certificate_sha256"] != generation
            or type(record["not_before"]) is not int
            or type(record["not_after"]) is not int
            or not 0 < record["not_before"] < record["not_after"]
            or any(not exchange.hex_digest(record[k]) for k in (
                "leaf_sha256", "csr_sha256", "public_key_sha256"))):
        raise InstallError("TLS generation identity mismatch")
    pem = local.private_read(directory / "fullchain.pem", 50000)
    key = local.private_read(directory / "privkey.pem", 12000)
    if local.sha(pem) != generation:
        raise InstallError("TLS chain fingerprint mismatch")
    blocks = split_chain(pem)
    leaf = blocks[0]
    leaf_der = local.command("x509", "-outform", "DER", data=leaf).stdout
    leaf_pub = local.command("x509", "-pubkey", "-noout", data=leaf).stdout
    leaf_spki = local.command("pkey", "-pubin", "-outform", "DER", data=leaf_pub).stdout
    local.command("pkey", "-check", "-noout", data=key)
    key_spki = local.command("pkey", "-pubout", "-outform", "DER", data=key).stdout
    if (local.sha(leaf_der) != record["leaf_sha256"] or key_spki != leaf_spki
            or local.sha(key_spki) != record["public_key_sha256"]
            or exchange.certificate_times(pem) != (record["not_before"], record["not_after"])):
        raise InstallError("Stored TLS key, certificate or validity mismatch")
    return record


def current_generation(store):
    path = store / CURRENT
    try:
        target = os.readlink(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise InstallError("Unexpected current TLS pointer") from None
    match = re.fullmatch(r"generations/([0-9a-f]{64})", target)
    if match is None:
        raise InstallError("Unsafe current TLS pointer")
    return match.group(1)


def select(store, generation):
    current_generation(store)  # Reject a foreign file or unsafe pointer.
    path = store / CURRENT
    if generation is None:
        path.unlink(missing_ok=True)
    else:
        if not exchange.hex_digest(generation):
            raise InstallError("Invalid TLS generation pointer")
        tmp = store / (".current-" + secrets.token_hex(12))
        try:
            os.symlink("generations/" + generation, tmp)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    local.fsync_dir(store)


def reload_and_verify(callback, store, generation, record):
    """Callback must consume the fixed generation path, not two mutable aliases."""
    path = None if generation is None else store / "generations" / generation
    try:
        # A callback reporting success must not have moved the pointer or
        # modified the immutable generation. Preserve the journal if it did.
        if callback(path, record) is not True:
            return False
        return current_generation(store) == generation
    except Exception:
        return False


def rollback(store, journal, identity, callback):
    old = journal["old"]
    previous = None if old is None else inspect_bundle(store, old, identity)
    selected = current_generation(store)
    if selected not in (old, journal["new"]):
        raise InstallError("TLS pointer changed outside transaction")
    select(store, old)
    if not reload_and_verify(callback, store, old, previous):
        return {"status": "ROLLBACK_UNCONFIRMED", "published": False}
    if old is not None:
        try:
            if inspect_bundle(store, old, identity) != previous:
                raise InstallError("Rollback generation changed")
        except (OSError, ValueError):
            return {"status": "ROLLBACK_UNCONFIRMED", "published": False}
    (store / PENDING).unlink()
    local.fsync_dir(store)
    return {"status": "ROLLED_BACK", "generation": old, "published": False}


def activate(root, spec, pin, generation, *, reload_verify):
    """Switch verified bundle only under a durable journal.

    The caller must implement a trusted service-specific reload and health
    proof, including rollback/no-service proof for an absent old generation.
    No default callback, no shell command or live activation from this file.
    """
    node, identity = approved_node(root, spec, pin)
    if not exchange.hex_digest(generation) or not callable(reload_verify):
        raise InstallError("Reviewed generation and service verification required")
    store = node / STORE
    local.private_dir(store)
    with writer.locked(store) as fd:
        if fd is None:
            return {"status": "WAIT_TLS_LOCK", "published": False}
        journal = read_json_optional(store / PENDING)
        if journal is not None:
            if (set(journal) != {"identity", "old", "new"}
                    or journal["identity"] != identity
                    or not exchange.hex_digest(journal["new"])
                    or (journal["old"] is not None and not exchange.hex_digest(journal["old"]))
                    or journal["old"] == journal["new"]):
                raise InstallError("Invalid pending TLS transaction")
            # Interrupted or unconfirmed prior switch is never committed by
            # elapsed time. Restore previous selection and verify it first.
            return rollback(store, journal, identity, reload_verify)
        new = inspect_bundle(store, generation, identity)
        candidate = store / "generations" / generation
        pem = local.private_read(candidate / "fullchain.pem", 50000)
        csr = local_csr(node, identity, pin)
        if (new["csr_sha256"] != csr["csr_sha256"]
                or new["public_key_sha256"] != csr["public_key_sha256"]
                or exchange.verify_certificate(pem, csr, spec, pin) != generation):
            raise InstallError("TLS generation no longer matches approved local CSR")
        if verify_public_chain(pem, identity["hostname"]) != new["leaf_sha256"]:
            raise InstallError("Current CA verification differs")
        local.command("x509", "-noout", "-checkend", str(tls_stage.MIN_REMAINING_SECONDS),
                      data=pem)
        old = current_generation(store)
        previous = None if old is None else inspect_bundle(store, old, identity)
        if old == generation:
            if reload_and_verify(reload_verify, store, generation, new):
                try:
                    if inspect_bundle(store, generation, identity) == new:
                        return {"status": "UNCHANGED_VERIFIED", "generation": generation, "published": False}
                except (OSError, ValueError):
                    pass
            return {"status": "HEALTH_UNCONFIRMED", "published": False}
        if previous is not None and new["not_after"] <= previous["not_after"]:
            raise InstallError("Replacement certificate does not extend expiry")
        journal = {"identity": identity, "old": old, "new": generation}
        atomic_json(store / PENDING, journal)
        select(store, generation)
        if not reload_and_verify(reload_verify, store, generation, new):
            return rollback(store, journal, identity, reload_verify)
        # Re-read the selected bundle after service verification. A drifted
        # generation must never be acknowledged as committed.
        try:
            if inspect_bundle(store, generation, identity) != new:
                raise InstallError("Selected TLS generation changed")
        except (OSError, ValueError):
            return rollback(store, journal, identity, reload_verify)
        (store / PENDING).unlink()
        local.fsync_dir(store)
        return {"status": "TLS_SWITCH_VERIFIED", "generation": generation,
                "previous": old, "published": False}

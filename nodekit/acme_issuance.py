"""Resumable, staging-only ACME DNS-01 orchestration.

This library is not a deployed service. A trusted controller supplies a
registered staging CA client, a CSR produced on the target VPS, and reviewed
inventory. The private certificate key never leaves the VPS. No production
certificate installation, CA trust claim, or subscriber activation.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets

import dns_plan
import dns_writer as writer
import dns_acme_txt as txt
from dns_yandex import ProviderError

STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"
PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
ROOT = Path("/root/mnebyvpn-controller/acme-orders")
STATE = "order.json"
MAX_STATE = 16384
STATUSES = {"pending", "ready", "processing", "valid", "invalid"}


class CAError(RuntimeError):
    """Unknown/temporarily unavailable CA result; retry only the same order."""


def read_state(directory):
    try:
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW |
                     os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as source:
        meta = os.fstat(source.fileno())
        if not writer.private(meta) or not 1 <= meta.st_size <= MAX_STATE:
            raise writer.WriterError("Unsafe ACME order journal")
        raw = source.read(MAX_STATE + 1)
        if len(raw) != meta.st_size:
            raise writer.WriterError("Changed ACME order journal")
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise writer.WriterError("Duplicate ACME journal field")
                obj[key] = value
            return obj
        state = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(state, dict):
        raise writer.WriterError("Invalid ACME order journal")
    return state


def save_state(directory, state):
    raw = json.dumps(state, sort_keys=True).encode()
    if len(raw) > MAX_STATE:
        raise writer.WriterError("ACME order journal too large")
    temp = ".order-" + secrets.token_hex(12)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(raw)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temp, STATE, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temp, dir_fd=directory)
        except FileNotFoundError:
            pass


def result(status, **extra):
    return dict(status=status, environment="staging", published=False,
                activation_enabled=False, production_certificate=False, **extra)


def validate_view(view, host, ref=None):
    if (not isinstance(view, dict) or set(view) != {"ref", "status", "identifiers", "challenges"}
            or not isinstance(view["ref"], str) or not 1 <= len(view["ref"]) <= 2048
            or (ref is not None and ref != view["ref"])
            or not isinstance(view["status"], str) or view["status"] not in STATUSES
            or not isinstance(view["identifiers"], list)
            or any(not isinstance(name, str) for name in view["identifiers"])
            or sorted(view["identifiers"]) != sorted([host, "*." + host])
            or not isinstance(view["challenges"], list) or len(view["challenges"]) != 2):
        raise CAError("Unexpected ACME order")
    seen = set()
    for ch in view["challenges"]:
        if (not isinstance(ch, dict) or set(ch) != {"name", "status", "digest"}
                or ch["name"] not in (host, "*." + host) or ch["name"] in seen
                or ch["status"] not in ("pending", "processing", "valid", "invalid")
                or (ch["status"] in ("pending", "processing") and
                    (not isinstance(ch["digest"], str) or not txt.TOKEN.fullmatch(ch["digest"])))):
            raise CAError("Unexpected ACME authorization")
        seen.add(ch["name"])
    return view


def run_step(api, ca, country, fleet_root, intent_root, csr_pem, expected_ns,
             *, order_root=ROOT, writer_root=writer.ROOT,
             check_csr=None, check_certificate=None):
    """One bounded step; repeat on WAIT statuses with identical CSR/account.

    ca implements the staging driver contract in acme_staging_driver.py.
    CAError means an ambiguous response; a lost newOrder reply is fenced.
    Returns public PEM bytes only after a completed certificate + TXT cleanup.
    A future scheduler must persist the result, handle retry cadence, and
    explicitly retire the completed journal before a new renewal.
    """
    return _run_step(api, ca, country, fleet_root, intent_root, csr_pem, expected_ns,
                     order_root=order_root, writer_root=writer_root,
                     directory_url=STAGING, check_csr=check_csr,
                     check_certificate=check_certificate)


def _run_step(api, ca, country, fleet_root, intent_root, csr_pem, expected_ns,
              *, order_root, writer_root, directory_url, check_csr=None,
              check_certificate=None):
    """Internal shared state machine. Production caller supplies mandatory trust checks."""
    from acme_staging_driver import validate_csr, validate_staging_certificate
    if directory_url not in (STAGING, PRODUCTION):
        raise ValueError("Unreviewed ACME directory")
    production = directory_url == PRODUCTION
    if production and check_certificate is None:
        raise ValueError("Production certificate trust verification required")
    check_csr = check_csr or validate_csr
    check_certificate = check_certificate or validate_staging_certificate
    def outcome(status, **extra):
        if not production:
            return result(status, **extra)
        return dict(status=status, environment="production", published=False,
                    activation_enabled=False,
                    production_certificate=status == "PRODUCTION_CERTIFICATE_READY", **extra)
    intent = dns_plan.load_intent(country, fleet_root, intent_root)
    host = intent["host"]
    if ca.directory_url != directory_url:
        raise ValueError("ACME directory does not match approved environment")
    if not isinstance(ca.account_id, str) or not 1 <= len(ca.account_id) <= 2048:
        raise ValueError("Registered staging account required")
    if not isinstance(csr_pem, bytes) or not 1 <= len(csr_pem) <= 32768:
        raise ValueError("Invalid CSR")
    check_csr(csr_pem, host)
    identity = {"schema_version": 1, "node_id": intent["node_id"], "host": host,
                "csr_sha256": hashlib.sha256(csr_pem).hexdigest(),
                "account_id": ca.account_id, "zone_id": api._zone_id,
                "directory": directory_url}
    # Private per-country directory, distinct from the DNS writer directory.
    # Lock ordering: lifecycle first, global DNS writer second.
    with writer.locked(Path(order_root) / country) as directory:
        if directory is None:
            return outcome("WAIT_ORDER_LOCK")
        state = read_state(directory)
        if state is None:
            state = dict(identity, ref=None, tokens=None, order_id=secrets.token_hex(16),
                         phase="creating", certificate_sha256=None)
            save_state(directory, state)
            try:
                view = validate_view(ca.create(csr_pem), host)
            except CAError:
                return outcome("WAIT_ORDER_ID")
            state.update(ref=view["ref"], phase="active")
            save_state(directory, state)
        else:
            if (set(state) != set(identity) | {"ref", "tokens", "order_id", "phase", "certificate_sha256"}
                    or any(state.get(k) != val for k, val in identity.items())
                    or not isinstance(state["order_id"], str)
                    or not txt.ORDER.fullmatch(state["order_id"])
                    or state["phase"] not in ("creating", "active", "completed", "failed")
                    or (state["certificate_sha256"] is not None and
                        (not isinstance(state["certificate_sha256"], str)
                         or len(state["certificate_sha256"]) != 64
                         or any(ch not in "0123456789abcdef" for ch in state["certificate_sha256"])))
                    or (state["phase"] == "completed" and state["certificate_sha256"] is None)
                    or (state["phase"] == "creating" and state["ref"] is not None)
                    or (state["phase"] != "creating" and
                        (not isinstance(state["ref"], str) or not 1 <= len(state["ref"]) <= 2048))):
                return outcome("BLOCKED")
            if state["ref"] is None:
                return outcome("WAIT_ORDER_ID")
            try:
                view = validate_view(ca.read(state["ref"]), host, state["ref"])
            except CAError:
                return outcome("WAIT_CA")

        tokens = state["tokens"]
        if tokens is not None and (not isinstance(tokens, list) or not 1 <= len(tokens) <= 2
                or any(not isinstance(t, str) or not txt.TOKEN.fullmatch(t) for t in tokens)
                or len(set(tokens)) != len(tokens)):
            raise writer.WriterError("Invalid ACME order digests")

        def dns_action(action):
            return txt.change(api, country, fleet_root, intent_root,
                              state["order_id"], tokens, action, root=writer_root)["status"]

        def cleanup_terminal():
            if tokens is not None:
                status = dns_action("cleanup")
                if status == "API_MATCHED":
                    return True
                if status != "NO_OWNERSHIP":
                    return False
            # NO_OWNERSHIP alone is ambiguous: an unconfirmed receipt
            # may remain. Only absence of both files and fence is clean.
            with writer.locked(writer_root) as dns_dir:
                return (dns_dir is not None and not writer.fenced(dns_dir)
                        and writer.read_operation(dns_dir) is None
                        and txt.read_receipt(dns_dir, country + ".acme-txt.json") is None
                        and txt.read_receipt(dns_dir, country + ".acme-txt-confirmed.json") is None)

        if state["phase"] == "failed":
            return outcome("CA_FAILED")
        if state["phase"] == "completed" and view["status"] != "valid":
            return outcome("BLOCKED")

        try:
            if view["status"] == "invalid" or any(
                    ch["status"] == "invalid" for ch in view["challenges"]):
                # Cleanup only on terminal order status. A failed
                # authorization alone is not a terminal order confirmation.
                if view["status"] != "invalid":
                    return outcome("WAIT_CA")
                if not cleanup_terminal():
                    return outcome("WAIT_CLEANUP")
                state["phase"] = "failed"
                save_state(directory, state)
                return outcome("CA_FAILED")
            if view["status"] == "valid":
                if any(ch["status"] != "valid" for ch in view["challenges"]):
                    return outcome("WAIT_CA")
                pem = ca.certificate(view["ref"])
                if not isinstance(pem, bytes) or not 1 <= len(pem) <= 50000:
                    return outcome("BLOCKED")
                fingerprint = hashlib.sha256(pem).hexdigest()
                if state["certificate_sha256"] not in (None, fingerprint):
                    return outcome("BLOCKED")
                try:
                    check_certificate(csr_pem, pem, host)
                except (ValueError, TypeError):
                    # An invalid candidate must not be delivered or treated
                    # as success. Terminal TXT ownership can be cleaned only
                    # by reviewed recovery; retain the order for inspection.
                    return outcome("BLOCKED")
                if state["certificate_sha256"] is None:
                    state["certificate_sha256"] = fingerprint
                    save_state(directory, state)
                if state["phase"] != "completed":
                    if not cleanup_terminal():
                        return outcome("WAIT_CLEANUP")
                    state["phase"] = "completed"
                    save_state(directory, state)
                return outcome("PRODUCTION_CERTIFICATE_READY" if production else "STAGING_CERTIFICATE_READY", certificate_pem=pem,
                              certificate_sha256=fingerprint)
            if view["status"] == "processing":
                return outcome("WAIT_CA")
            if view["status"] == "ready":
                if any(ch["status"] != "valid" for ch in view["challenges"]):
                    return outcome("WAIT_CA")
                ca.finalize(view["ref"], csr_pem)
                return outcome("WAIT_CA")

            pending = [ch for ch in view["challenges"] if ch["status"] == "pending"]
            if not pending:
                return outcome("WAIT_CA")
            active = sorted({ch["digest"] for ch in view["challenges"]
                             if ch["status"] in ("pending", "processing")})
            if tokens is None:
                tokens = active
                state["tokens"] = tokens
                save_state(directory, state)
            elif not set(active).issubset(tokens):
                return outcome("BLOCKED")
            status = dns_action("present")
            if status != "API_MATCHED":
                return outcome(status)
            proof = txt.verify_propagation(api, country, fleet_root, intent_root,
                                           state["order_id"], tokens, expected_ns,
                                           root=writer_root)
            if proof.get("status") != "TXT_VERIFIED" or proof.get("acme_txt_verified") is not True:
                return outcome(proof["status"] if proof.get("status") != "TXT_VERIFIED" else "WAIT_DNS")
            # The lifecycle lock spans proof and challenge submission.
            # Repeated requests address the same order, never create a new one.
            for ch in pending:
                ca.answer(view["ref"], ch["name"], ch["digest"])
            return outcome("WAIT_CA")
        except CAError:
            return outcome("WAIT_CA")
        except ProviderError:
            return outcome("WAIT_PROVIDER")

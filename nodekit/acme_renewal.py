"""Controller-owned, resumable initial issuance and renewal (staging only).

One scheduled tick, no sleeps or service activation. A future trusted RU188
scheduler invokes tick with reviewed inventory and existing CA/SSH credentials.
Use this coordinator from the first order; do not mix direct run_step callers
or migrate an existing order automatically.
"""
from __future__ import annotations

from pathlib import Path
import secrets
import time

import acme_exchange as exchange
import acme_issuance as issuance
import acme_local_csr as local
import dns_acme_txt as txt
import dns_plan
import dns_writer as writer
import fleet_plan
import provision_node

ROOT = Path("/root/mnebyvpn-controller/acme-renewal")
DAY = 86400
RETRY = 300
MAX_RENEWAL_LEAD = 30 * DAY


def renewal_due(start, end):
    if type(start) is not int or type(end) is not int or not 0 < start < end:
        raise ValueError("Invalid certificate interval")
    # Renew in the last third of actual lifetime, no earlier than 30 days
    # before expiry. This also accommodates shorter-lived certificates.
    return end - min(MAX_RENEWAL_LEAD, (end - start) // 3)


def report(status, state=None, **extra):
    result = issuance.result(status, **extra)
    if state is not None:
        result.update(generation=state["pending"], previous=state["last"],
                      next_check_at=state["retry_at"])
    return result


def generation_valid(value):
    return isinstance(value, str) and exchange.GENERATION.fullmatch(value) is not None


def verify_state(state, identity):
    if (set(state) != {"identity", "pending", "last", "retry_at", "csr_sha256", "blocked"}
            or state["identity"] != identity
            or type(state["retry_at"]) is not int or state["retry_at"] < 0
            or type(state["blocked"]) is not bool
            or (state["pending"] is not None and not generation_valid(state["pending"]))
            or (state["csr_sha256"] is not None and not exchange.hex_digest(state["csr_sha256"]))):
        raise writer.WriterError("Renewal journal does not match approved identity")
    last = state["last"]
    if last is not None:
        if (not isinstance(last, dict) or set(last) != {
                "generation", "certificate_sha256", "not_before", "not_after", "renew_at"}
                or not generation_valid(last["generation"])
                or not exchange.hex_digest(last["certificate_sha256"])
                or last["renew_at"] != renewal_due(last["not_before"], last["not_after"])
                or state["pending"] == last["generation"]
                or state["csr_sha256"] is None):
            raise writer.WriterError("Invalid previous renewal receipt")
    elif state["pending"] is None:
        raise writer.WriterError("Missing initial issuance generation")


def dns_idle(country, writer_root):
    with writer.locked(writer_root) as directory:
        if directory is None:
            return False
        return (not writer.fenced(directory) and writer.read_operation(directory) is None
                and txt.read_receipt(directory, country + ".acme-txt.json") is None
                and txt.read_receipt(directory, country + ".acme-txt-confirmed.json") is None)


def private_subdir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    local.private_dir(path)
    local.fsync_dir(path.parent)


def tick(api, ca, country, fleet_root, intent_root, private_key, expected_ns,
         *, root=ROOT, writer_root=writer.ROOT, legacy_order_root=issuance.ROOT,
         transport=exchange.ssh_exchange, issue=issuance.run_step, clock=time.time):
    """Run at most one due step of a staging issuance/renewal.

    The same controller lock spans collect, issuance, and delivery. A
    persisted generation selects an immutable subdirectory and remote
    candidate. Temporary failures reuse it; terminal/ambiguous order
    failures require review rather than silently create another order.
    """
    entry, spec = fleet_plan.inventory(fleet_root, country)
    intent = dns_plan.load_intent(country, fleet_root, intent_root)
    pin = entry["expected_identity_public_sha256"]
    if not exchange.hex_digest(pin) or ca.directory_url != issuance.STAGING:
        raise ValueError("Approved node identity and staging CA required")
    if (not isinstance(expected_ns, (tuple, list)) or not expected_ns
            or any(not isinstance(n, str) or not n for n in expected_ns)
            or len(set(expected_ns)) != len(expected_ns)):
        raise ValueError("Reviewed authoritative nameservers required")
    identity = {"schema_version": 1, "environment": "staging", "node_id": entry["node_id"],
                "spec_sha256": provision_node.spec_digest(spec), "pin": pin,
                "ssh_ipv4": entry["ssh_ipv4"], "intent": intent,
                "account_id": ca.account_id, "zone_id": api._zone_id,
                "expected_ns": sorted(expected_ns)}
    now = int(clock())
    if now <= 0:
        raise ValueError("Invalid controller clock")
    root = Path(root)
    local.private_dir(root)
    regional = root / country
    private_subdir(regional)
    with writer.locked(regional) as directory:
        if directory is None:
            return report("WAIT_RENEWAL_LOCK")
        state = issuance.read_state(directory)
        if state is None:
            # This path starts from initial issuance only. Any previous
            # direct ACME order requires explicit migration/reconciliation.
            legacy = Path(legacy_order_root) / country / issuance.STATE
            if legacy.exists() or legacy.is_symlink():
                return report("BLOCKED_LEGACY_ORDER")
            if not dns_idle(country, writer_root):
                return report("WAIT_DNS_IDLE")
            state = {"identity": identity, "pending": secrets.token_hex(16),
                     "last": None, "retry_at": 0, "csr_sha256": None, "blocked": False}
            issuance.save_state(directory, state)
        verify_state(state, identity)
        if state["blocked"]:
            return report("REVIEW_REQUIRED", state)
        if now < state["retry_at"]:
            return report("WAIT_SCHEDULE", state)
        if state["pending"] is None:
            if now < state["last"]["renew_at"]:
                return report("NOT_DUE", state, renew_at=state["last"]["renew_at"])
            if not dns_idle(country, writer_root):
                return report("WAIT_DNS_IDLE", state)
            state["pending"] = secrets.token_hex(16)
            issuance.save_state(directory, state)

        # Persist the retry cadence before external calls. A process crash
        # cannot cause immediate repeated external work or a new generation.
        state["retry_at"] = now + RETRY
        issuance.save_state(directory, state)
        generation = state["pending"]
        order_root = regional / generation
        private_subdir(order_root)
        private_subdir(order_root / country)
        try:
            receipt = exchange.collect(country, fleet_root, private_key, exchange=transport)
            csr = exchange.verify_csr_receipt(receipt, spec, pin)
            if state["csr_sha256"] is None:
                state["csr_sha256"] = receipt["csr_sha256"]
                issuance.save_state(directory, state)
            elif state["csr_sha256"] != receipt["csr_sha256"]:
                state["blocked"] = True
                issuance.save_state(directory, state)
                return report("BLOCKED_CSR_CHANGED", state)

            outcome = issue(api, ca, country, fleet_root, intent_root, csr, expected_ns,
                            order_root=order_root, writer_root=writer_root)
            if (not isinstance(outcome, dict) or outcome.get("environment") != "staging"
                    or any(outcome.get(flag) is not False for flag in (
                        "production_certificate", "published", "activation_enabled"))):
                state["blocked"] = True
                issuance.save_state(directory, state)
                return report("BLOCKED_ISSUANCE_RESULT", state)
            status = outcome.get("status")
            if status in ("CA_FAILED", "WAIT_ORDER_ID", "BLOCKED", "PROVIDER_FAILED"):
                state["blocked"] = True
                issuance.save_state(directory, state)
                return report(status, state)
            if status in ("WAIT_CA", "WAIT_CLEANUP", "WAIT_DNS", "WAIT_LOCK",
                          "WAIT_ORDER_LOCK", "WAIT_PROVIDER"):
                return report(status, state)
            if status != "STAGING_CERTIFICATE_READY":
                state["blocked"] = True
                issuance.save_state(directory, state)
                return report("BLOCKED_ISSUANCE_RESULT", state)
            pem = outcome["certificate_pem"]
            start, end = exchange.certificate_times(pem)
            last = state["last"]
            if last is not None and (end <= last["not_after"]
                    or outcome["certificate_sha256"] == last["certificate_sha256"]):
                state["blocked"] = True
                issuance.save_state(directory, state)
                return report("BLOCKED_NONEXTENDING_CERTIFICATE", state)
            # deliver verifies exact certificate/CSR and signed remote ack.
            # A lost response is safe: retry stores the same generation only.
            ack = exchange.deliver(country, fleet_root, private_key, receipt, outcome,
                                   exchange=transport, generation=generation)
            state["last"] = {"generation": generation,
                             "certificate_sha256": ack["certificate_sha256"],
                             "not_before": start, "not_after": end,
                             "renew_at": renewal_due(start, end)}
            state["pending"] = None
            state["retry_at"] = state["last"]["renew_at"]
            issuance.save_state(directory, state)
            return report("STAGING_RENEWAL_STORED", state,
                          stored_generation=generation,
                          renew_at=state["last"]["renew_at"])
        except (exchange.ExchangeError, local.LocalCSRError, OSError):
            # No journal or old candidate is removed. Reentry uses the
            # same order and generation; operator can inspect safe statuses.
            return report("WAIT_EXCHANGE", state)

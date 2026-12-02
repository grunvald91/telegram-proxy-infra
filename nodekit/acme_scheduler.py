#!/usr/bin/env python3
"""RU188-only, opt-in Nodekit staging ACME runner. No production CA or listeners.

Fixed private configuration paths, one regional tick per invocation.
No account creation, token issuance, SSH credential provisioning or
systemd enabling. The systemd template is deliberately inert until an
operator installs and enables it after reviewing the live prerequisites.
"""
from __future__ import annotations

import importlib.metadata
import json
import os
from pathlib import Path
import sys
import time

# The installed script is invoked with -I. The complete root-owned code
# bundle must be validated before any sibling import.
if __name__ == "__main__":
    install = Path("/opt/mnebyvpn-nodekit/acme-runtime")
    if (Path(__file__) != install / "acme_scheduler.py" or
            install.resolve() != install or os.geteuid() != 0):
        raise SystemExit(2)
    import stat
    for path in (install, *install.iterdir()):
        meta = path.lstat()
        if (meta.st_uid != 0 or meta.st_mode & 0o022 or
                (path == install and not stat.S_ISDIR(meta.st_mode)) or
                (path != install and not stat.S_ISREG(meta.st_mode))):
            raise SystemExit(2)
    sys.path.insert(0, str(install))

import acme_exchange as exchange
import acme_issuance as issuance
import acme_local_csr as local
import acme_renewal as renewal
import acme_staging_driver as driver
import dns_plan
import dns_verify
import dns_writer as writer
import dns_yandex
import fleet_host_trust as trust
import fleet_plan
import provision_node

ROOT = Path("/root/mnebyvpn-controller/acme-scheduler")
PACKAGES = ("acme", "josepy", "cryptography", "requests")
SAFE_STATUSES = frozenset({
    "WAIT_RENEWAL_LOCK", "WAIT_DNS_IDLE", "WAIT_SCHEDULE", "NOT_DUE",
    "WAIT_CA", "WAIT_CLEANUP", "WAIT_DNS", "WAIT_LOCK", "WAIT_ORDER_LOCK",
    "WAIT_PROVIDER", "WAIT_EXCHANGE", "WAIT_SCHEDULER_LOCK",
    "BLOCKED_LEGACY_ORDER", "REVIEW_REQUIRED", "BLOCKED_CSR_CHANGED",
    "CA_FAILED", "WAIT_ORDER_ID", "BLOCKED", "PROVIDER_FAILED",
    "BLOCKED_ISSUANCE_RESULT", "BLOCKED_NONEXTENDING_CERTIFICATE",
    "STAGING_RENEWAL_STORED", "REPLAN_REQUIRED",
})


class SchedulerError(ValueError):
    pass


def config_for(root, country):
    if not isinstance(country, str) or not fleet_plan.COUNTRY.fullmatch(country):
        raise SchedulerError("Reviewed country required")
    root = Path(root)
    local.private_dir(root)
    regional = root / country
    local.private_dir(regional)
    config = local.read_json(regional / "config.json", 16384)
    if (set(config) != {"schema_version", "country", "environment", "enabled",
                        "dns_write_approved", "zone_id", "nameservers",
                        "account_uri", "account_key_sha256", "versions"}
            or type(config["schema_version"]) is not int or config["schema_version"] != 1
            or config["country"] != country or config["environment"] != "staging"
            or config["enabled"] is not True or config["dns_write_approved"] is not True
            or not isinstance(config["zone_id"], str)
            or not dns_yandex.IDENT.fullmatch(config["zone_id"])
            or not exchange.hex_digest(config["account_key_sha256"])):
        raise SchedulerError("Explicit reviewed staging DNS approval required")
    driver.staging_url(config["account_uri"])
    ns = config["nameservers"]
    if (not isinstance(ns, list) or not 1 <= len(ns) <= 12
            or any(not isinstance(n, str) or not dns_verify.FQDN.fullmatch(n) for n in ns)
            or len(set(ns)) != len(ns)):
        raise SchedulerError("Reviewed nameservers required")
    versions = config["versions"]
    if (not isinstance(versions, dict) or set(versions) != set(PACKAGES)
            or any(not isinstance(v, str) or not 1 <= len(v) <= 100 for v in versions.values())):
        raise SchedulerError("Reviewed dependency versions required")
    return regional, config


def build_ca(regional, config):
    return build_reviewed_ca(regional, config, issuance.STAGING)


def build_reviewed_ca(regional, config, directory_url):
    if directory_url not in (issuance.STAGING, issuance.PRODUCTION):
        raise SchedulerError("Unapproved ACME environment")
    driver.checked_url(config["account_uri"], directory_url)
    for package in PACKAGES:
        if importlib.metadata.version(package) != config["versions"][package]:
            raise SchedulerError("ACME dependency version differs")
    from acme import client, messages
    import josepy
    # Account key is deliberately loaded on RU188 only and never logged.
    raw = local.private_read(regional / "account.jwk.json", 32768)
    if local.sha(raw) != config["account_key_sha256"]:
        raise SchedulerError("ACME account key differs from approved digest")
    key = josepy.JWK.json_loads(raw.decode("ascii"))
    registration = messages.RegistrationResource.from_json(
        local.read_json(regional / "registration.json", 16384))
    if registration.uri != config["account_uri"]:
        raise SchedulerError("ACME account registration differs")
    # Use one explicit algorithm compatible with the reviewed RSA key.
    if not isinstance(key, josepy.JWKRSA):
        raise SchedulerError("Reviewed RSA staging account required")
    class StagingNetwork(client.ClientNetwork):
        def _send_request(self, method, url, *args, **kwargs):
            driver.checked_url(url, directory_url)
            kwargs["allow_redirects"] = False
            kwargs["verify"] = "/etc/ssl/certs/ca-certificates.crt"
            response = super()._send_request(method, url, *args, **kwargs)
            if 300 <= response.status_code < 400:
                raise issuance.CAError("Unexpected ACME redirect")
            return response
    net = StagingNetwork(key=key, account=registration, alg=josepy.RS256,
                         verify_ssl=True, timeout=15)
    # ClientNetwork overwrites the per-request verify argument with this
    # property. Bind it to the OS CA bundle explicitly.
    net.verify_ssl = "/etc/ssl/certs/ca-certificates.crt"
    net.session.trust_env = False
    directory = client.ClientV2.get_directory(directory_url, net)
    cls = driver.StagingDriver if directory_url == issuance.STAGING else driver.ProductionDriver
    return cls(client.ClientV2(directory, net))


def build_api(regional, config):
    # A separate credential manager must atomically refresh this short-lived
    # IAM token. Never silently request a broader credential or use env proxy.
    raw = local.private_read(regional / "dns.iam-token", 16384)
    return dns_yandex.YandexDNS(config["zone_id"], raw.decode("ascii").strip())


def verify_delegation(nameservers, *, query=dns_verify.dig):
    deadline = time.monotonic() + 180
    def ask(server, name, kind, recurse=False):
        if time.monotonic() >= deadline:
            raise dns_verify.DNSWait("Delegation verification deadline")
        return query(server, name, kind, recurse)
    return dns_verify.discover_authority(nameservers, ask)


def safe_report(country, status):
    if status not in SAFE_STATUSES:
        raise SchedulerError("Unknown scheduler outcome")
    return {"country": country, "status": status, "environment": "staging",
            "production_certificate": False, "published": False,
            "activation_enabled": False}


def run(country, *, root=ROOT, renewal_root=renewal.ROOT, writer_root=writer.ROOT,
        legacy_order_root=issuance.ROOT,
        api_factory=build_api, ca_factory=build_ca, controller_check=trust.check_controller,
        collect=exchange.collect, delegation=verify_delegation, verify=dns_verify.verify,
        tick=renewal.tick):
    controller_check()
    regional, config = config_for(root, country)
    fleet_root = regional / "fleet"
    intent_root = regional / "dns-intent"
    for path in (fleet_root, intent_root, Path(renewal_root), Path(writer_root)):
        local.private_dir(path)
    for path in (fleet_root / (country + ".json"), intent_root / (country + ".json")):
        local.private_read(path, 4096)
    entry, spec = fleet_plan.inventory(fleet_root, country)
    intent = dns_plan.load_intent(country, fleet_root, intent_root)
    if not exchange.hex_digest(entry["expected_identity_public_sha256"]):
        raise SchedulerError("Independent node identity approval required")
    key = regional / "node-ssh.key"
    local.private_read(key, 32768)
    with writer.locked(regional) as lock:
        if lock is None:
            return safe_report(country, "WAIT_SCHEDULER_LOCK")
        state_dir = Path(renewal_root) / country
        state_file = state_dir / issuance.STATE
        if state_dir.exists() or state_dir.is_symlink():
            local.private_dir(state_dir)
        initial = not (state_file.exists() or state_file.is_symlink())
        if not initial:
            # Check the durable schedule without opening an ACME session or
            # reading short-lived IAM credentials on every idle timer tick.
            identity = {"schema_version": 1, "environment": "staging",
                        "node_id": entry["node_id"], "spec_sha256": provision_node.spec_digest(spec),
                        "pin": entry["expected_identity_public_sha256"], "ssh_ipv4": entry["ssh_ipv4"],
                        "intent": intent, "account_id": config["account_uri"], "zone_id": config["zone_id"],
                        "expected_ns": sorted(config["nameservers"])}
            with writer.locked(state_dir) as state_lock:
                if state_lock is None:
                    return safe_report(country, "WAIT_RENEWAL_LOCK")
                state = issuance.read_state(state_lock)
                if state is None:
                    raise SchedulerError("Renewal journal disappeared")
                renewal.verify_state(state, identity)
                if state["blocked"]:
                    return safe_report(country, "REVIEW_REQUIRED")
                if int(time.time()) < state["retry_at"]:
                    return safe_report(country, "WAIT_SCHEDULE")
                if state["pending"] is None and int(time.time()) < state["last"]["renew_at"]:
                    return safe_report(country, "NOT_DUE")
        legacy = Path(legacy_order_root) / country / issuance.STATE
        if initial and (legacy.exists() or legacy.is_symlink()):
            return safe_report(country, "BLOCKED_LEGACY_ORDER")
        api = api_factory(regional, config)
        ca = ca_factory(regional, config)
        if initial:
            # Verify the node before any DNS mutation and check actual
            # delegation before invoking the existing strict A writer.
            collect(country, fleet_root, key)
            try:
                delegation(config["nameservers"])
            except dns_verify.DNSWait:
                return safe_report(country, "WAIT_DNS")
            dns_result = api.add_from_inventory(country, fleet_root, intent_root,
                                                writer_root=writer_root)
            status = dns_result.get("status")
            if status != "API_MATCHED":
                return safe_report(country, status)
            proof = verify(country, fleet_root, intent_root, config["nameservers"])
            if proof.get("status") != "DNS_VERIFIED" or proof.get("authoritative_verified") is not True:
                return safe_report(country, "WAIT_DNS")
        # Once the renewal journal exists, do not run the A writer: a
        # pending TXT operation must resume under its original ACME order.
        result = tick(api, ca, country, fleet_root, intent_root, key, config["nameservers"],
                      root=renewal_root, writer_root=writer_root,
                      legacy_order_root=legacy_order_root)
        if (not isinstance(result, dict) or result.get("environment") != "staging"
                or any(result.get(flag) is not False for flag in (
                    "published", "production_certificate", "activation_enabled"))):
            raise SchedulerError("Unexpected renewal result")
        return safe_report(country, result["status"])


def main():
    if len(sys.argv) != 2:
        return 2
    try:
        # Never emit exception strings, CA responses, PEMs or credentials.
        print(json.dumps(run(sys.argv[1]), sort_keys=True))
        return 0
    except Exception:
        print("nodekit_acme_scheduler_blocked=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Explicit production issuance tick for an unpublished reviewed Nodekit node.

Reuses the staging-proven DNS-01 state machine and signed exchange. Does
not activate a certificate or a listener. No production timer installed.
"""
from pathlib import Path
import os
import sys
import stat

if __name__ == "__main__":
    install = Path("/opt/mnebyvpn-nodekit/acme-runtime")
    if (Path(__file__) != install / "acme_production.py" or install.resolve() != install
            or os.geteuid() != 0):
        raise SystemExit(2)
    for path in (install, *install.iterdir()):
        meta = path.lstat()
        if (meta.st_uid != 0 or meta.st_mode & 0o022 or
                (path == install and not stat.S_ISDIR(meta.st_mode)) or
                (path != install and not stat.S_ISREG(meta.st_mode))):
            raise SystemExit(2)
    sys.path.insert(0, str(install))
import time

import acme_exchange as ex
import acme_issuance as issue
import acme_local_csr as local
import acme_renewal as renewal
import acme_scheduler as scheduler
import acme_staging_driver as driver
import acme_tls_install as tls
import dns_plan
import dns_verify
import dns_writer as writer
import fleet_host_trust as trust
import fleet_plan
import provision_node

ROOT = Path("/root/mnebyvpn-controller/acme-production")


def production_check(csr, pem, host):
    driver.validate_staging_certificate(csr, pem, host)
    tls.verify_public_chain(pem, host)


def staging_proof(staging_root, staging_orders, country, entry, spec, intent,
                  config, receipt):
    # The staging timer must be explicitly disabled before production
    # begins. Both entry points serialize under the same staging lock.
    regional = staging_root / country
    local.private_dir(regional)
    prior = local.read_json(regional / "config.json", 16384)
    if (prior.get("enabled") is not False or prior.get("environment") != "staging"
            or prior.get("country") != country or prior.get("zone_id") != config["zone_id"]
            or prior.get("nameservers") != config["nameservers"]):
        raise ValueError("Disable staging scheduler after verified success")
    driver.staging_url(prior.get("account_uri"))
    state_dir = staging_orders / country
    with writer.locked(state_dir) as lock:
        if lock is None:
            raise ValueError("Staging order still busy")
        state = issue.read_state(lock)
        if state is None:
            raise ValueError("Missing staging success")
        identity = {"schema_version": 1, "environment": "staging",
                    "node_id": entry["node_id"], "spec_sha256": provision_node.spec_digest(spec),
                    "pin": entry["expected_identity_public_sha256"], "ssh_ipv4": entry["ssh_ipv4"],
                    "intent": intent, "account_id": prior["account_uri"],
                    "zone_id": config["zone_id"], "expected_ns": sorted(config["nameservers"])}
        renewal.verify_state(state, identity)
        if (state["blocked"] or state["pending"] is not None or state["last"] is None
                or state["last"]["not_after"] <= int(time.time())
                or state["csr_sha256"] != receipt["csr_sha256"]
                or state["last"]["certificate_sha256"] != config["staging_certificate_sha256"]):
            raise ValueError("Approved staging certificate/CSR proof required")


def run(country, *, root=ROOT, staging_root=scheduler.ROOT,
        staging_orders=renewal.ROOT, writer_root=writer.ROOT,
        controller_check=trust.check_controller, collect=ex.collect_production,
        api_factory=scheduler.build_api, ca_factory=scheduler.build_reviewed_ca,
        verify=dns_verify.verify, step=issue._run_step, deliver=ex.deliver_production):
    controller_check()
    if not isinstance(country, str) or not fleet_plan.COUNTRY.fullmatch(country):
        raise ValueError("Invalid country")
    root, staging_root, staging_orders = map(Path, (root, staging_root, staging_orders))
    for path in (root, staging_root, staging_orders, Path(writer_root)):
        local.private_dir(path)
    region = root / country
    stage_region = staging_root / country
    local.private_dir(region)
    local.private_dir(stage_region)
    config = local.read_json(region / "config.json", 16384)
    required = {"schema_version", "country", "environment", "enabled", "dns_write_approved",
                "production_issuance_allowed", "zone_id", "nameservers", "account_uri",
                "account_key_sha256", "versions", "staging_certificate_sha256"}
    if (set(config) != required or type(config["schema_version"]) is not int
            or config["schema_version"] != 1 or config["country"] != country
            or config["environment"] != "production"
            or any(config[k] is not True for k in ("enabled", "dns_write_approved",
                                                   "production_issuance_allowed"))
            or not ex.hex_digest(config["account_key_sha256"])
            or not ex.hex_digest(config["staging_certificate_sha256"])
            or not isinstance(config["zone_id"], str)
            or not scheduler.dns_yandex.IDENT.fullmatch(config["zone_id"])):
        raise ValueError("Explicit production approval required")
    driver.checked_url(config["account_uri"], issue.PRODUCTION)
    ns = config["nameservers"]
    if (not isinstance(ns, list) or not 1 <= len(ns) <= 12
            or any(not isinstance(n, str) or not dns_verify.FQDN.fullmatch(n) for n in ns)
            or len(set(ns)) != len(ns)):
        raise ValueError("Reviewed authoritative nameservers required")
    if (not isinstance(config["versions"], dict)
            or set(config["versions"]) != set(scheduler.PACKAGES)
            or any(not isinstance(v, str) or not 1 <= len(v) <= 100 for v in config["versions"].values())):
        raise ValueError("Reviewed dependencies required")
    fleet_root, intent_root = region / "fleet", region / "dns-intent"
    for path in (fleet_root, intent_root):
        local.private_dir(path)
        local.private_read(path / (country + ".json"), 4096)
    entry, spec = fleet_plan.inventory(fleet_root, country)
    intent = dns_plan.load_intent(country, fleet_root, intent_root)
    key = region / "node-ssh.key"
    local.private_read(key, 32768)
    pin = entry["expected_identity_public_sha256"]
    ex.identity_for(spec, pin)
    def report(status, **extra):
        return dict(status=status, environment="production", published=False,
                    activation_enabled=False, **extra)
    with writer.locked(stage_region) as shared:
        if shared is None:
            return report("WAIT_SCHEDULER_LOCK")
        with writer.locked(region) as lock:
            if lock is None:
                return report("WAIT_SCHEDULER_LOCK")
            receipt = collect(country, fleet_root, key)
            csr = ex.verify_csr_receipt(receipt, spec, pin)
            staging_proof(staging_root, staging_orders, country, entry, spec, intent, config, receipt)
            orders = region / "orders"
            state_dir = orders / country
            for path in (orders, state_dir):
                renewal.private_subdir(path)
            completed = local.read_json(region / "prepared.json", 4096) if (
                (region / "prepared.json").exists() or (region / "prepared.json").is_symlink()) else None
            if completed is not None:
                expected_identity = ex.identity_for(spec, pin)
                if (any(completed.get(k) != v for k,v in expected_identity.items())
                        or completed.get("csr_sha256") != receipt["csr_sha256"]
                        or completed.get("status") != "PRODUCTION_CERTIFICATE_PREPARED"
                        or completed.get("environment") != "production"
                        or completed.get("production_certificate") is not True
                        or completed.get("published") is not False
                        or completed.get("activation_enabled") is not False
                        or not ex.hex_digest(completed.get("certificate_sha256"))
                        or not ex.hex_digest(completed.get("leaf_sha256"))):
                    raise ValueError("Production preparation journal differs")
                # A recorded delivery is not a fresh remote health check.
                return report("PRODUCTION_PREPARATION_RECORDED",
                              certificate_sha256=completed["certificate_sha256"])
            if not ((state_dir / issue.STATE).exists() or (state_dir / issue.STATE).is_symlink()) and not renewal.dns_idle(country, writer_root):
                return report("WAIT_DNS_IDLE")
            proof = verify(country, fleet_root, intent_root, ns)
            if proof.get("status") != "DNS_VERIFIED" or proof.get("authoritative_verified") is not True:
                return report("WAIT_DNS")
            api = api_factory(region, config)
            ca = ca_factory(region, config, issue.PRODUCTION)
            if ca.directory_url != issue.PRODUCTION or ca.account_id != config["account_uri"]:
                raise ValueError("Production account mismatch")
            outcome = step(api, ca, country, fleet_root, intent_root, csr, ns,
                           order_root=orders, writer_root=writer_root,
                           directory_url=issue.PRODUCTION, check_certificate=production_check)
            if (outcome.get("environment") != "production"
                    or outcome.get("published") is not False or outcome.get("activation_enabled") is not False):
                raise ValueError("Unexpected production outcome")
            status = outcome.get("status")
            if status != "PRODUCTION_CERTIFICATE_READY":
                if status not in scheduler.SAFE_STATUSES or outcome.get("production_certificate") is not False:
                    raise ValueError("Unexpected production status")
                return report(status)
            ack = deliver(country, fleet_root, key, receipt, outcome)
            if ex.encoded(ack) != ex.encoded(ex.production_receipt(spec, pin, receipt, outcome["certificate_pem"])):
                raise ValueError("Production preparation receipt differs")
            # Durable public acknowledgement, never PEM or private key.
            tls.atomic_json(region / "prepared.json", ack)
            return report("PRODUCTION_CERTIFICATE_PREPARED",
                          certificate_sha256=ack["certificate_sha256"])

def main():
    import json
    if len(sys.argv) != 2:
        return 2
    try:
        result = run(sys.argv[1])
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print("nodekit_production_acme_blocked=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

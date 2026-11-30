import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_scheduler as m
import acme_runtime_install as install
import acme_issuance as issuance
import acme_local_csr as local
import dns_verify
import dns_writer as writer
import fleet_plan
import dns_plan
import provision_node


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.root = base / "scheduler"
        self.region = self.root / "nl"
        self.renew = base / "renewal"
        self.dns = base / "dns-writer"
        self.legacy = base / "legacy"
        for path in (self.root, self.region, self.renew, self.dns, self.legacy,
                     self.region / "fleet", self.region / "dns-intent"):
            path.mkdir(mode=0o700)
        self.config = {
            "schema_version": 1, "country": "nl", "environment": "staging",
            "enabled": True, "dns_write_approved": True, "zone_id": "test-zone",
            "nameservers": ["ns1.example.net."],
            "account_uri": "https://acme-staging-v02.api.letsencrypt.org/acme/acct/123",
            "account_key_sha256": "a"*64, "versions": {p: "reviewed" for p in m.PACKAGES},
        }
        local.write_new(self.region / "config.json", json.dumps(self.config).encode())
        self.entry = {
            "schema_version": 1, "country_code": "NL", "node_id": "nl-test-01",
            "advertise_host": "nl.mnebyvpn.site", "ssh_ipv4": "8.8.4.4",
            "role": "combined", "services": fleet_plan.SERVICES,
            "listeners": fleet_plan.LISTENERS, "status": "testing",
            "automatic_bootstrap_allowed": True, "subscriber_publication_allowed": False,
            "expected_identity_public_sha256": "b"*64,
        }
        local.write_new(self.region / "fleet" / "nl.json", json.dumps(self.entry).encode())
        local.write_new(self.region / "dns-intent" / "nl.json", json.dumps({
            "schema_version": 1, "node_id": "nl-test-01", "country_code": "NL",
            "zone": "mnebyvpn.site", "country_ipv4": "8.8.8.8",
            "personal_dot_ipv4": "9.9.9.9", "ttl": 300, "dns_planning_allowed": True,
        }).encode())
        local.write_new(self.region / "node-ssh.key", b"fixture, not a credential")
        self.events = []
        self.dns_status = "API_MATCHED"
        self.proof = {"status": "DNS_VERIFIED", "authoritative_verified": True}
        self.outcome = issuance.result("WAIT_CA")

    def rewrite(self):
        (self.region / "config.json").write_text(json.dumps(self.config))

    def api(self, region, config):
        self.events.append("api")
        return self

    def ca(self, region, config):
        self.events.append("ca")
        return object()

    def collect(self, *args):
        self.events.append("identity")
        return {}

    def delegation(self, *args):
        self.events.append("delegation")
        return ["8.8.8.8"]

    def add_from_inventory(self, *args, **kwargs):
        self.events.append("address")
        return {"status": self.dns_status}

    def verify(self, *args):
        self.events.append("propagation")
        return self.proof

    def tick(self, *args, **kwargs):
        self.events.append("renewal")
        return self.outcome

    def run_step(self, **overrides):
        args = dict(root=self.root, renewal_root=self.renew,
                    writer_root=self.dns, legacy_order_root=self.legacy,
                    api_factory=self.api, ca_factory=self.ca,
                    controller_check=lambda: self.events.append("controller"),
                    collect=self.collect, delegation=self.delegation,
                    verify=self.verify, tick=self.tick)
        args.update(overrides)
        return m.run("nl", **args)

    def test_initial_path_orders_identity_delegation_dns_and_issuance(self):
        report = self.run_step()
        self.assertEqual(self.events, ["controller", "api", "ca", "identity",
                                      "delegation", "address", "propagation", "renewal"])
        self.assertEqual(report["status"], "WAIT_CA")
        self.assertFalse(report["published"])
        self.assertFalse(report["activation_enabled"])

    def existing_state(self, retry_at=0, blocked=False):
        regional = self.renew / "nl"
        regional.mkdir(mode=0o700)
        entry, spec = fleet_plan.inventory(self.region / "fleet", "nl")
        intent = dns_plan.load_intent("nl", self.region / "fleet", self.region / "dns-intent")
        identity = {"schema_version": 1, "environment": "staging", "node_id": entry["node_id"],
                    "spec_sha256": provision_node.spec_digest(spec),
                    "pin": entry["expected_identity_public_sha256"], "ssh_ipv4": entry["ssh_ipv4"],
                    "intent": intent, "account_id": self.config["account_uri"],
                    "zone_id": self.config["zone_id"], "expected_ns": self.config["nameservers"]}
        state = {"identity": identity, "pending": "a"*32, "last": None,
                 "retry_at": retry_at, "csr_sha256": None, "blocked": blocked}
        with writer.locked(regional) as lock:
            issuance.save_state(lock, state)

    def test_existing_renewal_skips_address_writer(self):
        self.existing_state()
        self.assertEqual(self.run_step()["status"], "WAIT_CA")
        self.assertEqual(self.events, ["controller", "api", "ca", "renewal"])

    def test_not_due_retry_does_not_open_network_clients(self):
        self.existing_state(retry_at=int(time.time()) + 600)
        self.assertEqual(self.run_step()["status"], "WAIT_SCHEDULE")
        self.assertEqual(self.events, ["controller"])

    def test_blocked_state_does_not_open_network_clients(self):
        self.existing_state(blocked=True)
        self.assertEqual(self.run_step()["status"], "REVIEW_REQUIRED")
        self.assertEqual(self.events, ["controller"])

    def test_dns_wait_prevents_order(self):
        self.dns_status = "WAIT_PROVIDER"
        self.assertEqual(self.run_step()["status"], "WAIT_PROVIDER")
        self.assertNotIn("renewal", self.events)
        self.dns_status = "API_MATCHED"
        self.proof["authoritative_verified"] = False
        self.assertEqual(self.run_step()["status"], "WAIT_DNS")
        self.assertNotIn("renewal", self.events)

    def test_delegation_failure_prevents_dns_write(self):
        def fail(*args):
            raise dns_verify.DNSWait("not approved")
        self.assertEqual(self.run_step(delegation=fail)["status"], "WAIT_DNS")
        self.assertNotIn("address", self.events)

    def test_identity_failure_prevents_dns_write(self):
        def fail(*args):
            raise ValueError("identity mismatch")
        with self.assertRaises(ValueError):
            self.run_step(collect=fail)
        self.assertNotIn("address", self.events)

    def test_config_approval_and_staging_guard(self):
        for field, value in (("enabled", False), ("dns_write_approved", False),
                             ("environment", "production"), ("nameservers", ["not-absolute"])):
            old = self.config[field]
            self.config[field] = value
            self.rewrite()
            with self.subTest(field=field), self.assertRaises(m.SchedulerError):
                self.run_step()
            self.config[field] = old
        self.assertNotIn("api", self.events)

    def test_legacy_and_parallel_ticks_blocked_before_external_calls(self):
        (self.legacy / "nl").mkdir(mode=0o700)
        local.write_new(self.legacy / "nl" / issuance.STATE, b"{}")
        self.assertEqual(self.run_step()["status"], "BLOCKED_LEGACY_ORDER")
        with writer.locked(self.region):
            self.assertEqual(self.run_step()["status"], "WAIT_SCHEDULER_LOCK")
        self.assertNotIn("api", self.events)

    def test_no_pem_or_arbitrary_status_in_report(self):
        self.outcome = issuance.result("STAGING_RENEWAL_STORED",
                                       certificate_pem=b"must not log")
        report = self.run_step()
        self.assertNotIn("certificate_pem", report)
        self.outcome = issuance.result("UNKNOWN")
        with self.assertRaises(m.SchedulerError):
            self.run_step()

    def test_dependency_mismatch_before_loading_secrets(self):
        with patch.object(m.importlib.metadata, "version", return_value="different"):
            with self.assertRaises(m.SchedulerError):
                m.build_ca(self.region, self.config)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.source = self.base / "source"
        self.source.mkdir(mode=0o700)
        self.dest = self.base / "opt" / "acme-runtime"
        for name in install.FILES:
            local.write_new(self.source / name, b"# reviewed fixture\n")
        self.root_patch = patch.object(local, "require_root")
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def test_atomic_install_idempotence_and_no_overwrite(self):
        result = install.install(self.source, dest=self.dest)
        self.assertEqual(result["status"], "ACME_RUNTIME_INSTALLED")
        self.assertFalse(result["services_changed"])
        self.assertEqual(result, install.install(self.source, dest=self.dest))
        (self.source / "nodekit.py").write_text("# changed\n")
        with self.assertRaises(ValueError):
            install.install(self.source, dest=self.dest)
        self.assertEqual((self.dest / "nodekit.py").read_bytes(), b"# reviewed fixture\n")

    def test_invalid_source_prevents_install(self):
        (self.source / "nodekit.py").write_text("def broken(")
        with self.assertRaises(SyntaxError):
            install.install(self.source, dest=self.dest)
        self.assertFalse(self.dest.exists())

    def test_symlink_source_rejected(self):
        path = self.source / "nodekit.py"
        path.unlink()
        path.symlink_to(self.source / "tls_stage.py")
        with self.assertRaises(OSError):
            install.install(self.source, dest=self.dest)
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()

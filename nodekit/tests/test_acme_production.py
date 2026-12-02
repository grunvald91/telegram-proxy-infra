import json
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_exchange as ex
import acme_issuance as issue
import acme_local_csr as local
import acme_production as prod
import acme_scheduler as scheduler
import acme_staging_driver as driver
import acme_tls_install as tls
import dns_plan
import dns_writer as writer
import provision_node
import test_acme_exchange as fixtures
import test_acme_tls_install as certs
import test_acme_issuance as orders


class ProductionExchangeTests(unittest.TestCase):
    def setUp(self):
        certs.AtomicTLSTests.setUp(self)

    def exchange(self, entry, private_key, request):
        return fixtures.ExchangeTests.exchange(self, entry, private_key, request)

    def approve(self):
        local.write_new(self.node / "production-acme-approval.json", ex.encoded(dict(
            ex.identity_for(self.spec, self.pin), schema_version=1,
            production_issuance_allowed=True, activation_enabled=False)))

    def collect(self):
        return ex.collect_production("nl", self.fleet, None, exchange=self.exchange)

    def outcome(self, pem):
        return dict(status="PRODUCTION_CERTIFICATE_READY", environment="production",
                    production_certificate=True, activation_enabled=False, published=False,
                    certificate_pem=pem, certificate_sha256=local.sha(pem))

    def deliver(self, receipt, outcome):
        return ex.deliver_production("nl", self.fleet, None, receipt, outcome,
                                     exchange=self.exchange)

    def test_explicit_approval_required_before_order(self):
        with self.assertRaises((OSError, ValueError)):
            self.collect()
        self.assertFalse(self.store.exists())

    def test_signed_delivery_uses_real_chain_and_preserves_no_selection(self):
        self.approve()
        receipt = self.collect()
        pem = certs.AtomicTLSTests.signed(self)
        outcome = self.outcome(pem)
        result = self.deliver(receipt, outcome)
        self.assertEqual(result["status"], "PRODUCTION_CERTIFICATE_PREPARED")
        self.assertEqual(result, self.deliver(receipt, outcome))
        self.assertIsNone(tls.current_generation(self.store))
        self.assertFalse((self.node / "tls").exists())
        self.assertNotIn("PRIVATE KEY", json.dumps(self.calls))
        self.assertEqual((self.store / "generations" / local.sha(pem) / "fullchain.pem").read_bytes(), pem)

    def test_untrusted_or_staging_issuance_cannot_prepare(self):
        self.approve()
        receipt = self.collect()
        pem = certs.AtomicTLSTests.signed(self)
        with self.assertRaises(ex.ExchangeError):
            self.deliver(receipt, dict(self.outcome(pem), environment="staging"))
        with patch.object(tls, "CAFILE", Path("/etc/ssl/certs/ca-certificates.crt")):
            with self.assertRaises(ValueError):
                self.deliver(receipt, self.outcome(pem))
        self.assertFalse(self.store.exists())

    def test_revoked_local_approval_blocks_delivery(self):
        self.approve()
        receipt = self.collect()
        pem = certs.AtomicTLSTests.signed(self)
        (self.node / "production-acme-approval.json").unlink()
        with self.assertRaises((OSError, ValueError)):
            self.deliver(receipt, self.outcome(pem))
        self.assertFalse(self.store.exists())


class ProductionOrderTests(unittest.TestCase):
    def setUp(self):
        orders.IssuanceTests.setUp(self)
        self.ca.directory_url = issue.PRODUCTION

    def step(self, check_certificate):
        with patch.object(issue.txt, "verify_propagation", return_value=self.proof):
            return issue._run_step(self.api, self.ca, "nl", self.fleet, self.intent,
                                   self.csr, ["ns1.example.net."], order_root=self.orders,
                                   writer_root=self.dns, directory_url=issue.PRODUCTION,
                                   check_csr=lambda csr, host: None,
                                   check_certificate=check_certificate)

    def test_staging_entry_cannot_open_production_order(self):
        with self.assertRaises(ValueError):
            orders.IssuanceTests.step(self)
        self.assertEqual(self.ca.creates, 0)
        with self.assertRaises(ValueError):
            self.step(None)
        self.assertEqual(self.ca.creates, 0)

    def test_production_order_reuses_state_and_cleanup(self):
        checker = lambda csr, pem, host: self.validated.append(pem)
        first = self.step(checker)
        self.assertEqual(first["status"], "WAIT_CA")
        self.assertFalse(first["production_certificate"])
        self.ca.status, self.ca.auth = "valid", ["valid", "valid"]
        ready = self.step(checker)
        self.assertEqual(ready["status"], "PRODUCTION_CERTIFICATE_READY")
        self.assertTrue(ready["production_certificate"])
        self.assertEqual(ready["environment"], "production")
        self.assertEqual(self.step(checker), ready)
        self.assertEqual(self.ca.creates, 1)
        self.assertEqual(len(self.api.writes), 2)
        self.ca.directory_url = issue.STAGING
        self.assertEqual(orders.IssuanceTests.step(self)["status"], "BLOCKED")

    def test_origin_guard_separates_environments(self):
        self.assertEqual(driver.checked_url(issue.PRODUCTION, issue.PRODUCTION), issue.PRODUCTION)
        for url in (issue.STAGING, "https://acme-v02.api.letsencrypt.org.evil.example/directory"):
            with self.assertRaises(issue.CAError):
                driver.checked_url(url, issue.PRODUCTION)


class StagingProofTests(unittest.TestCase):
    def setUp(self):
        fixtures.ExchangeTests.setUp(self)
        base = self.root.parent
        self.intent_root = base / "intent"
        self.intent_root.mkdir(mode=0o700)
        local.write_new(self.intent_root / "nl.json", ex.encoded({
            "schema_version": 1, "node_id": self.node.name, "country_code": "NL",
            "zone": "mnebyvpn.site", "country_ipv4": "8.8.8.8",
            "personal_dot_ipv4": "9.9.9.9", "ttl": 300, "dns_planning_allowed": True}))
        self.intent = dns_plan.load_intent("nl", self.fleet, self.intent_root)
        self.staging = base / "staging"
        self.orders = base / "renewal"
        for p in (self.staging, self.staging / "nl", self.orders, self.orders / "nl"):
            p.mkdir(mode=0o700)
        self.prior = {"enabled": False, "environment": "staging", "country": "nl",
                      "zone_id": "test-zone", "nameservers": ["ns1.example.net."],
                      "account_uri": issue.STAGING.replace("/directory", "/acme/acct/1")}
        self.config = dict(self.prior, staging_certificate_sha256="b"*64)
        self.receipt = fixtures.ExchangeTests.collect(self)
        now = int(time.time())
        self.state = {"identity": {
            "schema_version": 1, "environment": "staging", "node_id": self.node.name,
            "spec_sha256": provision_node.spec_digest(self.spec), "pin": self.pin,
            "ssh_ipv4": self.entry["ssh_ipv4"], "intent": self.intent,
            "account_id": self.prior["account_uri"], "zone_id": self.prior["zone_id"],
            "expected_ns": self.prior["nameservers"]},
            "pending": None, "last": {"generation": "c"*32, "certificate_sha256": "b"*64,
                "not_before": now, "not_after": now+30*86400, "renew_at": now+20*86400},
            "retry_at": now+20*86400, "csr_sha256": self.receipt["csr_sha256"], "blocked": False}
        self.save()

    def exchange(self, entry, private_key, request):
        return fixtures.ExchangeTests.exchange(self, entry, private_key, request)

    def save(self):
        path = self.staging / "nl" / "config.json"
        if path.exists():
            path.write_bytes(ex.encoded(self.prior))
        else:
            local.write_new(path, ex.encoded(self.prior))
        with writer.locked(self.orders / "nl") as lock:
            issue.save_state(lock, self.state)

    def proof(self):
        prod.staging_proof(self.staging, self.orders, "nl", self.entry, self.spec,
                           self.intent, self.config, self.receipt)

    def test_requires_matching_completed_staging_receipt(self):
        self.proof()
        self.config["staging_certificate_sha256"] = "d"*64
        with self.assertRaises(ValueError):
            self.proof()

    def test_staging_enabled_or_pending_prevents_production(self):
        self.prior["enabled"] = True
        self.save()
        with self.assertRaises(ValueError):
            self.proof()
        self.prior["enabled"] = False
        self.state["pending"] = "a"*32
        self.save()
        with self.assertRaises(ValueError):
            self.proof()


if __name__ == "__main__":
    unittest.main()

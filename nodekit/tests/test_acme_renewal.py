import json
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_renewal as m
import acme_exchange as ex
import acme_issuance as issuance
import acme_local_csr as local
import dns_writer as writer
import test_acme_exchange as exchange_fixture
import test_dns_acme_txt as dns_fixture
import test_acme_issuance as ca_fixture


class RenewalTests(unittest.TestCase):
    def setUp(self):
        exchange_fixture.ExchangeTests.setUp(self)
        base = self.root.parent
        self.intents = base / "intent"
        self.orders = base / "renew"
        self.dns = base / "dns"
        self.legacy = base / "legacy"
        for p in (self.intents, self.orders, self.dns, self.legacy):
            p.mkdir(mode=0o700)
        (self.intents / "nl.json").write_text(json.dumps({
            "schema_version": 1, "node_id": self.node.name, "country_code": "NL",
            "zone": "mnebyvpn.site", "country_ipv4": "8.8.8.8",
            "personal_dot_ipv4": "9.9.9.9", "ttl": 300, "dns_planning_allowed": True,
        }))
        self.api = dns_fixture.FakeAPI()
        self.ca = ca_fixture.FakeCA()
        self.now = int(time.time())
        self.issued = {}
        self.issue_calls = []
        self.ready = True
        self.failure = None
        self.days = 30
        self.drop_ack = False

    def transport(self, entry, private_key, request):
        result = exchange_fixture.ExchangeTests.exchange(self, entry, private_key, request)
        if self.drop_ack and request["action"] == "stage":
            raise ex.ExchangeError("lost delivery acknowledgement")
        return result

    def issue(self, api, ca, country, fleet_root, intent_root, csr, expected_ns,
              *, order_root, writer_root):
        self.issue_calls.append(order_root)
        if self.failure:
            return issuance.result(self.failure)
        if not self.ready:
            return issuance.result("WAIT_DNS")
        if order_root not in self.issued:
            self.issued[order_root] = exchange_fixture.ExchangeTests.cert(self, days=self.days)
        return exchange_fixture.ExchangeTests.issuance(self, self.issued[order_root])

    def tick(self):
        return m.tick(self.api, self.ca, "nl", self.fleet, self.intents, None,
                      ["ns1.example.net."], root=self.orders, writer_root=self.dns,
                      legacy_order_root=self.legacy, transport=self.transport,
                      issue=self.issue, clock=lambda: self.now)

    def test_initial_and_renewal_preserve_prior_certificate_and_key(self):
        first = self.tick()
        self.assertEqual(first["status"], "STAGING_RENEWAL_STORED")
        old_path = ex.generation_path(self.node, first["stored_generation"]) / "fullchain.pem"
        old = old_path.read_bytes()
        key = (self.node / local.DEST / local.KEY).read_bytes()
        self.now = first["renew_at"] - 1
        self.assertEqual(self.tick()["status"], "WAIT_SCHEDULE")
        self.assertEqual(len(self.issue_calls), 1)
        self.now = first["renew_at"]
        self.days = 60
        second = self.tick()
        self.assertEqual(second["status"], "STAGING_RENEWAL_STORED")
        self.assertNotEqual(first["stored_generation"], second["stored_generation"])
        self.assertEqual(old_path.read_bytes(), old)
        self.assertEqual((self.node / local.DEST / local.KEY).read_bytes(), key)
        self.assertFalse((self.node / "tls").exists())
        self.assertGreater(second["previous"]["not_after"], first["previous"]["not_after"])
        self.assertEqual(len(self.issued), 2)

    def test_wait_reuses_order_and_throttles(self):
        self.ready = False
        first = self.tick()
        self.assertEqual(first["status"], "WAIT_DNS")
        self.assertEqual(self.tick()["status"], "WAIT_SCHEDULE")
        self.now += m.RETRY
        self.ready = True
        second = self.tick()
        self.assertEqual(second["status"], "STAGING_RENEWAL_STORED")
        self.assertEqual(second["stored_generation"], first["generation"])
        self.assertEqual(self.issue_calls[0], self.issue_calls[1])

    def test_lost_delivery_ack_resumes_same_generation(self):
        self.drop_ack = True
        first = self.tick()
        self.assertEqual(first["status"], "WAIT_EXCHANGE")
        path = ex.generation_path(self.node, first["generation"]) / "fullchain.pem"
        old = path.read_bytes()
        self.now += m.RETRY
        self.drop_ack = False
        second = self.tick()
        self.assertEqual(second["status"], "STAGING_RENEWAL_STORED")
        self.assertEqual(second["stored_generation"], first["generation"])
        self.assertEqual(path.read_bytes(), old)
        self.assertEqual(len(self.issued), 1)

    def test_ambiguous_order_stays_blocked(self):
        self.failure = "WAIT_ORDER_ID"
        first = self.tick()
        self.assertEqual(first["status"], "WAIT_ORDER_ID")
        self.now += m.RETRY * 2
        self.failure = None
        again = self.tick()
        self.assertEqual(again["status"], "REVIEW_REQUIRED")
        self.assertEqual(again["generation"], first["generation"])
        self.assertEqual(len(self.issue_calls), 1)

    def test_unknown_issuance_status_blocks_renewal(self):
        self.failure = "UNEXPECTED_STATUS"
        result = self.tick()
        self.assertEqual(result["status"], "BLOCKED_ISSUANCE_RESULT")
        self.now += m.RETRY
        self.failure = None
        self.assertEqual(self.tick()["status"], "REVIEW_REQUIRED")
        self.assertEqual(len(self.issue_calls), 1)

    def test_dns_fence_prevents_new_order(self):
        with writer.locked(self.dns) as directory:
            writer.arm(directory)
        self.assertEqual(self.tick()["status"], "WAIT_DNS_IDLE")
        self.assertEqual(self.issue_calls, [])

    def test_legacy_order_requires_review(self):
        (self.legacy / "nl").mkdir(mode=0o700)
        (self.legacy / "nl" / issuance.STATE).write_text("{}")
        self.assertEqual(self.tick()["status"], "BLOCKED_LEGACY_ORDER")
        self.assertEqual(self.issue_calls, [])

    def test_nonextending_certificate_blocked_without_replacing_previous(self):
        first = self.tick()
        self.now = first["renew_at"]
        # A shorter-lifetime certificate must not become the next generation.
        self.days = 20
        second = self.tick()
        self.assertEqual(second["status"], "BLOCKED_NONEXTENDING_CERTIFICATE")
        self.assertEqual(first["previous"], second["previous"])
        self.assertFalse(ex.generation_path(self.node, second["generation"]).exists())

    def test_changed_approved_identity_blocks_resume(self):
        self.ready = False
        self.tick()
        self.ca.account_id = "other-account"
        self.now += m.RETRY
        with self.assertRaises(writer.WriterError):
            self.tick()

    def test_parallel_tick_is_refused(self):
        (self.orders / "nl").mkdir(mode=0o700)
        with writer.locked(self.orders / "nl"):
            self.assertEqual(self.tick()["status"], "WAIT_RENEWAL_LOCK")
        self.assertEqual(self.issue_calls, [])

    def test_actual_lifetime_policy(self):
        for days, lead in [(90, 30), (60, 20), (30, 10), (120, 30)]:
            start = 100
            end = start + days * m.DAY
            self.assertEqual(m.renewal_due(start, end), end - lead * m.DAY)


if __name__ == "__main__":
    unittest.main()

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_issuance as m
import acme_staging_driver as driver
import dns_writer as writer
import fleet_plan
import test_dns_acme_txt as fixtures

HOST = "nl.mnebyvpn.site"
TOKENS = fixtures.TOKENS


class FakeCA:
    directory_url = m.STAGING
    account_id = "staging-account-test"

    def __init__(self):
        self.creates = 0
        self.answers = []
        self.finalizations = 0
        self.reads = 0
        self.status = "pending"
        self.auth = ["pending", "pending"]
        self.fail_create = False
        self.fail_answer = False
        self.identifiers = [HOST, "*." + HOST]

    def view(self):
        return {"ref": "order-test", "status": self.status,
                "identifiers": self.identifiers,
                "challenges": [
                    {"name": name, "status": state, "digest": digest}
                    for name, state, digest in zip([HOST, "*." + HOST], self.auth, TOKENS)]}

    def create(self, csr):
        self.creates += 1
        if self.fail_create:
            raise m.CAError("lost create response")
        return self.view()

    def read(self, ref):
        self.reads += 1
        return self.view()

    def answer(self, ref, name, digest):
        self.answers.append((ref, name, digest))
        if self.fail_answer:
            self.auth[0] = "processing"
            raise m.CAError("lost response")

    def finalize(self, ref, csr):
        self.finalizations += 1

    def certificate(self, ref):
        return b"mock staging certificate"


class IssuanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.fleet = root / "fleet"
        self.intent = root / "intent"
        self.dns = root / "writer"
        self.orders = root / "orders"
        for p in (self.fleet, self.intent, self.dns, self.orders, self.orders / "nl"):
            p.mkdir(mode=0o700)
        (self.fleet / "nl.json").write_text(json.dumps({
            "schema_version": 1, "country_code": "NL", "node_id": "nl-test-01",
            "advertise_host": HOST, "ssh_ipv4": "8.8.4.4",
            "role": "combined", "services": fleet_plan.SERVICES,
            "listeners": fleet_plan.LISTENERS, "status": "testing",
            "automatic_bootstrap_allowed": True, "subscriber_publication_allowed": False,
            "expected_identity_public_sha256": None,
        }))
        (self.intent / "nl.json").write_text(json.dumps({
            "schema_version": 1, "node_id": "nl-test-01", "country_code": "NL",
            "zone": "mnebyvpn.site", "country_ipv4": "8.8.8.8",
            "personal_dot_ipv4": "9.9.9.9", "ttl": 300, "dns_planning_allowed": True,
        }))
        self.api = fixtures.FakeAPI()
        self.ca = FakeCA()
        self.csr = b"mock csr"
        self.proof = {"status": "TXT_VERIFIED", "acme_txt_verified": True}
        self.validated = []

    def step(self):
        with patch.object(m.txt, "verify_propagation", return_value=self.proof):
            return m.run_step(self.api, self.ca, "nl", self.fleet, self.intent,
                              self.csr, ["ns1.example.net."],
                              order_root=self.orders, writer_root=self.dns,
                              check_csr=lambda csr, host: None,
                              check_certificate=lambda csr, pem, host: self.validated.append(pem))

    def test_end_to_end_same_order_with_real_txt_module(self):
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.assertEqual(self.ca.creates, 1)
        self.assertEqual(len(self.api.writes), 1)
        self.assertEqual(len(self.ca.answers), 2)
        self.ca.status, self.ca.auth = "ready", ["valid", "valid"]
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.assertEqual(self.ca.finalizations, 1)
        self.ca.status = "processing"
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.assertIsNotNone(self.api.record)
        self.ca.status = "valid"
        output = self.step()
        self.assertEqual(output["status"], "STAGING_CERTIFICATE_READY")
        self.assertFalse(output["production_certificate"])
        self.assertFalse(output["activation_enabled"])
        self.assertIsNone(self.api.record)
        self.assertEqual(len(self.api.writes), 2)
        self.assertEqual(self.step()["status"], "STAGING_CERTIFICATE_READY")
        self.assertEqual(self.ca.creates, 1)
        self.assertEqual(len(self.api.writes), 2)

    def test_completed_order_rejects_changed_certificate_bytes(self):
        self.step()
        self.ca.status, self.ca.auth = "valid", ["valid", "valid"]
        self.assertEqual(self.step()["status"], "STAGING_CERTIFICATE_READY")
        self.ca.certificate = lambda ref: b"different certificate"
        self.assertEqual(self.step()["status"], "BLOCKED")
        self.assertEqual(self.ca.creates, 1)
        self.assertEqual(len(self.api.writes), 2)

    def test_valid_order_requires_valid_authorizations(self):
        self.step()
        self.ca.status = "valid"
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.assertIsNotNone(self.api.record)
        self.assertEqual(len(self.api.writes), 1)

    def test_malformed_ca_view_is_rejected(self):
        for changed in ({"status": []}, {"identifiers": [HOST, None]}):
            with self.subTest(changed=changed), self.assertRaises(m.CAError):
                m.validate_view(dict(self.ca.view(), **changed), HOST)

    def test_duplicate_order_journal_fields_refused(self):
        journal = self.orders / "nl" / m.STATE
        journal.write_text('{"phase":"active","phase":"completed"}')
        journal.chmod(0o600)
        with writer.locked(self.orders / "nl") as directory:
            with self.assertRaises(writer.WriterError):
                m.read_state(directory)

    def test_no_answer_until_proof(self):
        self.proof = {"status": "WAIT_DNS", "acme_txt_verified": False}
        self.assertEqual(self.step()["status"], "WAIT_DNS")
        self.assertEqual(self.ca.answers, [])
        self.proof = {"status": "TXT_VERIFIED", "acme_txt_verified": False}
        self.assertEqual(self.step()["status"], "WAIT_DNS")
        self.assertEqual(self.ca.answers, [])
        self.proof["acme_txt_verified"] = True
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.assertEqual(len(self.ca.answers), 2)
        self.assertEqual(self.ca.creates, 1)
        self.assertEqual(len(self.api.writes), 1)

    def test_unknown_create_response_fences_new_orders(self):
        self.ca.fail_create = True
        self.assertEqual(self.step()["status"], "WAIT_ORDER_ID")
        self.ca.fail_create = False
        self.assertEqual(self.step()["status"], "WAIT_ORDER_ID")
        self.assertEqual(self.ca.creates, 1)
        self.assertEqual(self.api.writes, [])

    def test_changed_csr_or_account_cannot_resume(self):
        self.step()
        old = self.csr
        self.csr = b"another csr"
        self.assertEqual(self.step()["status"], "BLOCKED")
        self.csr = old
        self.ca.account_id = "different account"
        self.assertEqual(self.step()["status"], "BLOCKED")

    def test_answer_loss_resumes_same_order_without_recreating_txt(self):
        self.ca.fail_answer = True
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.ca.fail_answer = False
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.assertEqual(len(self.ca.answers), 2)
        self.assertEqual(self.ca.answers[-1][1], "*." + HOST)
        self.assertEqual(len(self.api.writes), 1)
        self.assertEqual(self.ca.creates, 1)

    def test_invalid_authorization_alone_does_not_remove_txt(self):
        self.step()
        self.ca.auth[0] = "invalid"
        self.assertEqual(self.step()["status"], "WAIT_CA")
        self.assertIsNotNone(self.api.record)
        self.ca.status = "invalid"
        self.assertEqual(self.step()["status"], "CA_FAILED")
        self.assertIsNone(self.api.record)

    def test_wrong_identifiers_never_write_dns(self):
        self.ca.identifiers = [HOST, "other.example"]
        self.assertEqual(self.step()["status"], "WAIT_ORDER_ID")
        self.assertEqual(self.api.writes, [])
        self.assertEqual(self.ca.answers, [])

    def test_order_lock_and_staging_guard(self):
        with writer.locked(self.orders / "nl"):
            self.assertEqual(self.step()["status"], "WAIT_ORDER_LOCK")
        self.ca.directory_url = "https://acme-v02.api.letsencrypt.org/directory"
        with self.assertRaises(ValueError):
            self.step()
        self.assertEqual(self.ca.creates, 0)

    def test_cleanup_conflict_never_reports_ready(self):
        self.step()
        self.api.record["data"].append('"external"')
        self.ca.status, self.ca.auth = "valid", ["valid", "valid"]
        self.assertEqual(self.step()["status"], "WAIT_CLEANUP")
        self.assertEqual(len(self.api.writes), 1)


class DriverValidationTests(unittest.TestCase):
    def test_resource_urls_only_staging_origin(self):
        self.assertEqual(driver.staging_url(m.STAGING), m.STAGING)
        for value in ("http://" + driver.HOST + "/order",
                      "https://" + driver.HOST + ".example/order",
                      "https://user@" + driver.HOST + "/order",
                      "https://" + driver.HOST + "/order?query=1"):
            with self.subTest(value=value), self.assertRaises(m.CAError):
                driver.staging_url(value)


if __name__ == "__main__":
    unittest.main()

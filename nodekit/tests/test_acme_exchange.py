import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_exchange as m
import acme_local_csr as local
import fleet_plan
import provision_node


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.root = base / "stage"
        self.root.mkdir(mode=0o700)
        self.node = self.root / "nl-test-01"
        self.node.mkdir(mode=0o700)
        self.fleet = base / "fleet"
        self.fleet.mkdir(mode=0o700)
        identity = self.node / "identity"
        identity.mkdir(mode=0o700)
        private = identity / "node-private.pk8"
        local.write_new(private, local.command("genpkey", "-algorithm", "ED25519", "-outform", "DER").stdout)
        pub = local.command("pkey", "-inform", "DER", "-in", str(private),
                            "-pubout", "-outform", "DER").stdout
        local.write_new(identity / "node-public.spki", pub)
        self.pin = local.sha(pub)
        self.entry = {
            "schema_version": 1, "country_code": "NL", "node_id": self.node.name,
            "advertise_host": "nl.mnebyvpn.site", "ssh_ipv4": "8.8.4.4",
            "role": "combined", "services": fleet_plan.SERVICES,
            "listeners": fleet_plan.LISTENERS, "status": "testing",
            "automatic_bootstrap_allowed": True, "subscriber_publication_allowed": False,
            "expected_identity_public_sha256": self.pin,
        }
        self.fleet_file = self.fleet / "nl.json"
        self.fleet_file.write_text(json.dumps(self.entry))
        _, self.spec = fleet_plan.inventory(self.fleet, "nl")
        local.write_new(self.node / "manifest.json", json.dumps({
            "node_id": self.node.name, "advertise_host": self.spec["advertise_host"],
            "spec_sha256": provision_node.spec_digest(self.spec), "state": "testing",
            "registration_enabled": False, "activation_enabled": False,
        }).encode())
        self.calls = []

    def exchange(self, entry, private_key, request):
        self.calls.append(request)
        self.assertEqual(entry, self.entry)
        with patch.object(local, "require_root"):
            return m.remote(m.strict_json(m.encoded(request)), self.root)

    def collect(self):
        return m.collect("nl", self.fleet, None, exchange=self.exchange)

    def cert(self, key=None, san=None, days=30):
        host = self.spec["advertise_host"]
        return local.command("req", "-x509", "-new", "-config", "/dev/null",
                             "-key", str(key or self.node / local.DEST / local.KEY),
                             "-subj", "/CN=" + host,
                             "-addext", "subjectAltName=" + (san or "DNS:" + host + ",DNS:*." + host),
                             "-days", str(days), "-sha256").stdout

    def issuance(self, pem):
        return {"status": "STAGING_CERTIFICATE_READY", "environment": "staging",
                "production_certificate": False, "published": False,
                "activation_enabled": False, "certificate_pem": pem,
                "certificate_sha256": local.sha(pem)}

    def deliver(self, receipt, pem):
        return m.deliver("nl", self.fleet, None, receipt, self.issuance(pem),
                         exchange=self.exchange)

    def test_roundtrip_real_csr_and_isolated_certificate_candidate(self):
        receipt = self.collect()
        self.assertEqual(receipt, self.collect())
        self.assertNotIn("PRIVATE KEY", json.dumps(receipt))
        pem = self.cert()
        result = self.deliver(receipt, pem)
        self.assertEqual(result["status"], "STAGING_CERTIFICATE_STORED")
        self.assertFalse(result["production_certificate"])
        self.assertEqual(result, self.deliver(receipt, pem))
        self.assertEqual((self.node / m.DEST / "fullchain.pem").read_bytes(), pem)
        self.assertEqual(set(p.name for p in (self.node / m.DEST).iterdir()),
                         {"fullchain.pem", "manifest.json"})
        self.assertFalse((self.node / "tls").exists())
        self.assertNotIn("PRIVATE KEY", json.dumps(self.calls))

    def test_missing_identity_pin_stops_before_transport(self):
        self.entry["expected_identity_public_sha256"] = None
        self.fleet_file.write_text(json.dumps(self.entry))
        with self.assertRaises(m.ExchangeError):
            self.collect()
        self.assertEqual(self.calls, [])

    def test_mismatching_local_identity_refused(self):
        self.entry["expected_identity_public_sha256"] = "0" * 64
        self.fleet_file.write_text(json.dumps(self.entry))
        with self.assertRaises(m.ExchangeError):
            self.collect()
        self.assertFalse((self.node / local.DEST).exists())

    def test_receipt_tampering_refused(self):
        receipt = self.collect()
        for changes in ({"csr_sha256": "0"*64}, {"public_key_sha256": "0"*64},
                        {"node_identity_sha256": "0"*64}, {"private_key_exported": True},
                        {"private_key": "unexpected"}):
            with self.subTest(changes=changes), self.assertRaises(m.ExchangeError):
                m.verify_csr_receipt(dict(receipt, **changes), self.spec, self.pin)

    def test_wrong_cert_name_key_and_expiry_refused(self):
        receipt = self.collect()
        other = self.root / "other.key"
        local.write_new(other, local.command("genpkey", "-algorithm", "EC",
                                             "-pkeyopt", "ec_paramgen_curve:P-256").stdout)
        for pem in (self.cert(key=other), self.cert(san="DNS:other.example"),
                    self.cert(days=1), self.cert() + other.read_bytes()):
            with self.subTest(size=len(pem)), self.assertRaises((m.ExchangeError, local.LocalCSRError)):
                self.deliver(receipt, pem)
        self.assertFalse((self.node / m.DEST).exists())

    def test_stage_rejects_mismatched_csr_digest_and_unknown_fields(self):
        receipt = self.collect()
        request = {"action": "stage", "spec": self.spec, "node_identity_sha256": self.pin,
                   "csr_sha256": "0"*64, "certificate_pem": self.cert().decode("ascii"),
                   "nonce": "1"*64}
        with patch.object(local, "require_root"), self.assertRaises(m.ExchangeError):
            m.remote(request, self.root)
        request["csr_sha256"] = receipt["csr_sha256"]
        request["destination"] = "/etc/letsencrypt/live"
        with patch.object(local, "require_root"), self.assertRaises(m.ExchangeError):
            m.remote(request, self.root)
        self.assertFalse((self.node / m.DEST).exists())

    def test_existing_certificate_cannot_be_overwritten(self):
        receipt = self.collect()
        pem = self.cert()
        self.deliver(receipt, pem)
        with self.assertRaises(m.ExchangeError):
            self.deliver(receipt, self.cert())
        self.assertEqual((self.node / m.DEST / "fullchain.pem").read_bytes(), pem)

    def test_production_receipt_rejected(self):
        receipt = self.collect()
        issuance = dict(self.issuance(self.cert()), production_certificate=True)
        with self.assertRaises(m.ExchangeError):
            m.deliver("nl", self.fleet, None, receipt, issuance, exchange=self.exchange)
        self.assertEqual(len(self.calls), 1)

    def test_signed_receipt_rejects_replay_and_tampering(self):
        request = {"action": "csr", "spec": self.spec,
                   "node_identity_sha256": self.pin, "nonce": "1"*64}
        envelope = self.exchange(self.entry, None, request)
        self.assertEqual(m.verify_envelope(envelope, request, self.pin)["status"], "CSR_READY")
        with self.assertRaises((m.ExchangeError, local.LocalCSRError)):
            m.verify_envelope(envelope, dict(request, nonce="2"*64), self.pin)
        tampered = dict(envelope, receipt=dict(envelope["receipt"], published=True))
        with self.assertRaises((m.ExchangeError, local.LocalCSRError)):
            m.verify_envelope(tampered, request, self.pin)

    def test_duplicate_and_oversized_messages_rejected(self):
        for raw in (b'{"action":"csr","action":"stage"}', b"x"*(m.MAX_MESSAGE+1)):
            with self.assertRaises(m.ExchangeError):
                m.strict_json(raw)


if __name__ == "__main__":
    unittest.main()

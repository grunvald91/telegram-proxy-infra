import base64
import json
import textwrap
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_local_csr as m
import fleet_plan
import provision_node


class LocalCSRTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.root = base / "stage"
        self.root.mkdir(mode=0o700)
        self.node = self.root / "nl-test-01"
        self.node.mkdir(mode=0o700)
        self.spec_path = base / "spec.json"
        self.spec = {
            "schema_version": 1, "node_id": self.node.name,
            "role": "combined", "services": fleet_plan.SERVICES,
            "advertise_host": "nl.mnebyvpn.site", "listeners": fleet_plan.LISTENERS,
        }
        m.write_new(self.spec_path, json.dumps(self.spec).encode())
        self.stage = {
            "node_id": self.node.name, "advertise_host": self.spec["advertise_host"],
            "spec_sha256": provision_node.spec_digest(self.spec),
            "state": "testing", "registration_enabled": False, "activation_enabled": False,
        }
        m.write_new(self.node / "manifest.json", json.dumps(self.stage).encode())
        self.destination = self.node / m.DEST

    def prepare(self):
        # The production root gate is independently tested. All files in the
        # disposable CI fixture must still be private and owned by the runner.
        with patch.object(m, "require_root"):
            return m.prepare(self.spec_path, self.root)

    def test_real_openssl_key_and_csr_idempotent(self):
        first = self.prepare()
        self.assertEqual(first["status"], "CSR_READY")
        self.assertFalse(first["private_key_exported"])
        self.assertFalse(first["published"])
        self.assertIn("BEGIN CERTIFICATE REQUEST", first["csr_pem"])
        self.assertNotIn("PRIVATE KEY", json.dumps(first))
        key = (self.destination / m.KEY).read_bytes()
        self.assertEqual(m.validate_pair(key, first["csr_pem"].encode(),
                                         self.spec["advertise_host"]),
                         first["public_key_sha256"])
        second = self.prepare()
        self.assertEqual(first, second)
        self.assertEqual(key, (self.destination / m.KEY).read_bytes())
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o700)
        for path in self.destination.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertFalse((self.node / "tls").exists())

    def test_mismatched_csr_and_key_refused(self):
        self.prepare()
        other = m.command("genpkey", "-algorithm", "EC", "-pkeyopt",
                          "ec_paramgen_curve:P-256").stdout
        (self.destination / m.KEY).write_bytes(other)
        with self.assertRaises(m.LocalCSRError):
            self.prepare()
        self.assertEqual((self.destination / m.KEY).read_bytes(), other)

    def test_invalid_signature_rejected_even_with_zero_exit(self):
        self.prepare()
        key = (self.destination / m.KEY).read_bytes()
        csr = (self.destination / m.CSR).read_bytes()
        der = bytearray(base64.b64decode(b"".join(csr.splitlines()[1:-1])))
        der[-1] ^= 1
        tampered = ("-----BEGIN CERTIFICATE REQUEST-----\n"
                    + "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
                    + "\n-----END CERTIFICATE REQUEST-----\n").encode()
        with self.assertRaises(m.LocalCSRError):
            m.validate_pair(key, tampered, self.spec["advertise_host"])

    def test_duplicate_private_json_rejected(self):
        raw = self.spec_path.read_text()
        self.spec_path.write_text(raw[:-1] + ', "schema_version":1}')
        with self.assertRaises(m.LocalCSRError):
            self.prepare()
        self.assertFalse(self.destination.exists())

    def test_wrong_san_refused(self):
        self.prepare()
        key = (self.destination / m.KEY).read_bytes()
        wrong = m.command("req", "-new", "-key", str(self.destination / m.KEY),
                          "-subj", "/CN=nl.mnebyvpn.site",
                          "-addext", "subjectAltName=DNS:nl.mnebyvpn.site,DNS:other.example",
                          "-sha256").stdout
        with self.assertRaises(m.LocalCSRError):
            m.validate_pair(key, wrong, self.spec["advertise_host"])

    def test_active_node_and_changed_spec_refused(self):
        self.stage["state"] = "active"
        (self.node / "manifest.json").write_text(json.dumps(self.stage))
        with self.assertRaises(m.LocalCSRError):
            self.prepare()
        self.stage["state"] = "testing"
        self.stage["spec_sha256"] = "0" * 64
        (self.node / "manifest.json").write_text(json.dumps(self.stage))
        with self.assertRaises(m.LocalCSRError):
            self.prepare()
        self.assertFalse(self.destination.exists())

    def test_symlink_or_incomplete_candidate_refused(self):
        other = self.root / "other"
        other.mkdir(mode=0o700)
        self.destination.symlink_to(other, target_is_directory=True)
        with self.assertRaises(m.LocalCSRError):
            self.prepare()
        self.destination.unlink()
        self.destination.mkdir(mode=0o700)
        with self.assertRaises(m.LocalCSRError):
            self.prepare()
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_unsafe_permissions_refused(self):
        self.prepare()
        path = self.destination / m.KEY
        path.chmod(0o644)
        with self.assertRaises(m.LocalCSRError):
            self.prepare()
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_root_gate(self):
        with patch.object(m.os, "geteuid", return_value=1000):
            with self.assertRaises(m.LocalCSRError):
                m.prepare(self.spec_path, self.root)

    def test_failure_does_not_promote_partial_key(self):
        with patch.object(m, "validate_pair", side_effect=m.LocalCSRError("failure")):
            with self.assertRaises(m.LocalCSRError):
                self.prepare()
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.node.glob(".acme-candidate-*")))


if __name__ == "__main__":
    unittest.main()

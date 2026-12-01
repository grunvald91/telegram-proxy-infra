import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_tls_install as m
import acme_local_csr as local
import acme_exchange as ex
import dns_writer as writer
import test_acme_exchange as fixtures


class AtomicTLSTests(unittest.TestCase):
    def setUp(self):
        fixtures.ExchangeTests.setUp(self)
        self.store = self.node / m.STORE
        self.ca_key = self.root / "ca.key"
        self.ca_cert = self.root / "ca.pem"
        local.write_new(self.ca_key, local.command("genpkey", "-algorithm", "EC",
                                                   "-pkeyopt", "ec_paramgen_curve:P-256").stdout)
        local.write_new(self.ca_cert, local.command(
            "req", "-x509", "-new", "-config", "/dev/null", "-key", str(self.ca_key),
            "-subj", "/CN=Disposable offline test CA", "-days", "180",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-sha256").stdout)
        self.serial = 0
        self.reloads = []
        self.root_patch = patch.object(local, "require_root")
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.ca_patch = patch.object(m, "CAFILE", self.ca_cert)
        self.ca_patch.start()
        self.addCleanup(self.ca_patch.stop)
        fixtures.ExchangeTests.collect(self)

    def signed(self, days=30):
        self.serial += 1
        leaf = local.command("x509", "-req", "-in", str(self.node / local.DEST / local.CSR),
                             "-CA", str(self.ca_cert), "-CAkey", str(self.ca_key),
                             "-set_serial", str(self.serial), "-days", str(days),
                             "-copy_extensions", "copy", "-sha256").stdout
        return leaf + self.ca_cert.read_bytes()

    def prepare(self, pem):
        return m.prepare(self.root, self.spec, self.pin, pem)["generation"]

    def reload(self, path, record):
        self.reloads.append(None if path is None else path.name)
        if path is not None:
            self.assertEqual(local.sha((path / "fullchain.pem").read_bytes()),
                             record["certificate_sha256"])
        return True

    def activate(self, generation, callback=None):
        return m.activate(self.root, self.spec, self.pin, generation,
                          reload_verify=callback or self.reload)

    def test_trusted_prepare_switch_and_idempotent_reentry(self):
        pem = self.signed()
        generation = self.prepare(pem)
        self.assertEqual(self.prepare(pem), generation)
        self.assertIsNone(m.current_generation(self.store))
        self.assertEqual(self.activate(generation)["status"], "TLS_SWITCH_VERIFIED")
        self.assertEqual(m.current_generation(self.store), generation)
        self.assertEqual(self.activate(generation)["status"], "UNCHANGED_VERIFIED")
        self.assertFalse((self.node / "tls").exists())
        self.assertFalse((self.store / m.PENDING).exists())

    def test_untrusted_certificate_is_rejected(self):
        pem = self.signed()
        with patch.object(m, "CAFILE", Path("/etc/ssl/certs/ca-certificates.crt")):
            with self.assertRaises((m.InstallError, local.LocalCSRError)):
                self.prepare(pem)
        self.assertFalse(self.store.exists())

    def test_new_certificate_requires_expiry_extension(self):
        first = self.prepare(self.signed())
        self.activate(first)
        shorter = self.prepare(self.signed(days=20))
        with self.assertRaises(m.InstallError):
            self.activate(shorter)
        self.assertEqual(m.current_generation(self.store), first)

    def test_reload_failure_rolls_back_old_generation(self):
        first = self.prepare(self.signed())
        self.activate(first)
        old = (self.store / "generations" / first / "fullchain.pem").read_bytes()
        new = self.prepare(self.signed(days=60))
        def reject_new(path, record):
            self.reloads.append(path.name)
            return path.name != new
        self.assertEqual(self.activate(new, reject_new)["status"], "ROLLED_BACK")
        self.assertEqual(self.reloads[-2:], [new, first])
        self.assertEqual(m.current_generation(self.store), first)
        self.assertEqual((self.store / "generations" / first / "fullchain.pem").read_bytes(), old)
        self.assertFalse((self.store / m.PENDING).exists())

    def test_initial_failure_restores_no_selection(self):
        generation = self.prepare(self.signed())
        def verify_absence(path, record):
            return path is None and record is None
        self.assertEqual(self.activate(generation, verify_absence)["status"], "ROLLED_BACK")
        self.assertIsNone(m.current_generation(self.store))

    def test_rollback_failure_retains_fence_and_recovers(self):
        first = self.prepare(self.signed())
        self.activate(first)
        new = self.prepare(self.signed(days=60))
        self.assertEqual(self.activate(new, lambda path, record: False)["status"],
                         "ROLLBACK_UNCONFIRMED")
        self.assertTrue((self.store / m.PENDING).exists())
        self.assertEqual(m.current_generation(self.store), first)
        self.assertEqual(self.activate(new)["status"], "ROLLED_BACK")
        self.assertFalse((self.store / m.PENDING).exists())
        self.assertEqual(m.current_generation(self.store), first)

    def test_crash_after_switch_before_health_confirmation_recovers(self):
        first = self.prepare(self.signed())
        self.activate(first)
        new = self.prepare(self.signed(days=60))
        m.atomic_json(self.store / m.PENDING,
                      {"identity": ex.identity_for(self.spec, self.pin), "old": first, "new": new})
        m.select(self.store, new)
        self.assertEqual(self.activate(new)["status"], "ROLLED_BACK")
        self.assertEqual(m.current_generation(self.store), first)

    def test_changed_bundle_is_not_selected(self):
        generation = self.prepare(self.signed())
        path = self.store / "generations" / generation / "fullchain.pem"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaises(m.InstallError):
            self.activate(generation)
        self.assertIsNone(m.current_generation(self.store))

    def test_unsafe_pointer_and_concurrent_lock(self):
        generation = self.prepare(self.signed())
        with writer.locked(self.store):
            self.assertEqual(self.activate(generation)["status"], "WAIT_TLS_LOCK")
        (self.store / m.CURRENT).symlink_to("/etc/letsencrypt/live")
        with self.assertRaises(m.InstallError):
            self.activate(generation)
        self.assertEqual(self.reloads, [])

    def test_callback_success_does_not_commit_damaged_bundle(self):
        old = self.prepare(self.signed())
        self.activate(old)
        new = self.prepare(self.signed(days=60))
        def damage(path, record):
            if path.name == new:
                pem = path / "fullchain.pem"
                pem.write_bytes(pem.read_bytes() + b"\n")
            return True
        self.assertEqual(self.activate(new, damage)["status"], "ROLLED_BACK")
        self.assertEqual(m.current_generation(self.store), old)
        self.assertFalse((self.store / m.PENDING).exists())

    def test_candidate_directory_fsynced_before_promotion(self):
        events = []
        original_sync = local.fsync_dir
        original_promote = m.nodekit._promote_stage_noreplace
        def sync(path):
            events.append(("sync", path))
            return original_sync(path)
        def promote(source, dest):
            self.assertIn(("sync", source), events)
            return original_promote(source, dest)
        with patch.object(local, "fsync_dir", side_effect=sync), patch.object(
                m.nodekit, "_promote_stage_noreplace", side_effect=promote):
            self.prepare(self.signed())

    def test_rollback_callback_cannot_acknowledge_damaged_old_bundle(self):
        old = self.prepare(self.signed())
        self.activate(old)
        new = self.prepare(self.signed(days=60))
        def damage_old(path, record):
            if path.name == new:
                return False
            pem = path / "fullchain.pem"
            pem.write_bytes(pem.read_bytes() + b"\n")
            return True
        self.assertEqual(self.activate(new, damage_old)["status"], "ROLLBACK_UNCONFIRMED")
        self.assertTrue((self.store / m.PENDING).exists())

    def test_unchanged_callback_cannot_acknowledge_damaged_bundle(self):
        generation = self.prepare(self.signed())
        self.activate(generation)
        def damage(path, record):
            pem = path / "fullchain.pem"
            pem.write_bytes(pem.read_bytes() + b"\n")
            return True
        self.assertEqual(self.activate(generation, damage)["status"], "HEALTH_UNCONFIRMED")

    def test_existing_legacy_tls_not_modified(self):
        legacy = self.node / "tls"
        legacy.mkdir(mode=0o700)
        local.write_new(legacy / "fullchain.pem", b"legacy")
        generation = self.prepare(self.signed())
        self.activate(generation)
        self.assertEqual((legacy / "fullchain.pem").read_bytes(), b"legacy")

    def exchange(self, entry, private_key, request):
        return fixtures.ExchangeTests.exchange(self, entry, private_key, request)


if __name__ == "__main__":
    unittest.main()

"""Guarded RU188 subscriber-worker promotion never changes entitlement owners."""
import importlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import fi_awg_unified_subscription_activate as rollout

class UnifiedSubscriptionReleaseTests(unittest.TestCase):
    def test_source_pins_cover_complete_eight_module_closure(self):
        self.assertEqual(len(rollout.SOURCE),8)
        self.assertEqual(len(set(rollout.SOURCE)),8)
        self.assertIn("packages/provisioning/src/awg-in-subscription.ts",rollout.SOURCE)
        self.assertIn("packages/provisioning/src/awg-device-registration-worker.ts",rollout.SOURCE)
        self.assertIn("packages/provisioning/src/awg-subscriber-material.ts",rollout.SOURCE)
        self.assertEqual(rollout.CURRENT,"446c331249085adb6536e3d9913fb4b68abf6cd7")
        self.assertEqual(rollout.NEW,"eec5b86c62b6c58bdbda8735c7e75fd9f38fd859")

    def test_seed_is_never_silently_rotated(self):
        old=b"AWG_CONTROLLER_PUBLIC_SHA256=test\nMNEBYVPN_ENV=production\n"
        seed="ab"*32
        new=rollout.replace_env(old,{"AWG_INCY_SUBSCRIPTION_SEED":seed})
        self.assertEqual(new.count(seed.encode()),1)
        self.assertEqual(rollout.replace_env(new,{"AWG_INCY_SUBSCRIPTION_SEED":seed}),new)
        with self.assertRaises(rollout.Blocked):
            rollout.replace_env(new,{"AWG_INCY_SUBSCRIPTION_SEED":"cd"*32})
        with self.assertRaises(rollout.Blocked):
            rollout.replace_env(new+b"AWG_INCY_SUBSCRIPTION_SEED=other\n",
                {"AWG_INCY_SUBSCRIPTION_SEED":seed})

    def test_existing_worker_and_website_rollback_are_explicit(self):
        src=Path(rollout.__file__).read_text()
        self.assertIn("put_systemd_dropin(old_override)",src)
        self.assertIn("web.write_atomic(WORKER_ENV,old_worker)",src)
        self.assertIn("web.write_atomic(PUBLIC_ENV,old_web)",src)
        self.assertIn("web.launch(image,web.WEB_NAME,8792,PUBLIC_ENV",src)
        self.assertIn("cmd([\"systemctl\",\"restart\",UNIT]",src)
        self.assertNotIn("UPDATE vpn_release_flags",src)
        self.assertNotIn("DELETE FROM entitlements",src)
        self.assertNotIn("rm -rf /",src)

    def test_systemd_unit_writer_preserves_existing_reviewed_0644_mode(self):
        import stat
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"90-isolated-awg-worker.conf"
            with patch.object(rollout,"OVERRIDE",path):
                rollout.put_systemd_dropin(b"[Service]\\nWorkingDirectory=/opt/example\\n")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o644)
                self.assertEqual(path.read_bytes(),b"[Service]\\nWorkingDirectory=/opt/example\\n")
                rollout.put_systemd_dropin(b"[Service]\\nWorkingDirectory=/opt/other\\n")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o644)
                self.assertEqual(path.read_bytes(),b"[Service]\\nWorkingDirectory=/opt/other\\n")

    def test_pinned_git_object_is_independent_of_manifest(self):
        raw=b"test signed release\n"
        import hashlib
        expected=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        self.assertEqual(rollout.git_blob(raw),expected)


    def test_existing_worker_recovers_only_with_verified_preflight(self):
        def show(prop):
            return {"ActiveState":"failed","SubState":"running","MainPID":"42"}[prop]
        with patch.object(rollout,"verify_existing_subscription_worker") as verify, \
             patch.object(rollout,"active",side_effect=[False,True,True,True,True,True]), \
             patch.object(rollout,"show",side_effect=show), \
             patch.object(rollout,"cmd") as run, \
             patch.object(rollout.time,"sleep"), \
             patch.object(rollout.web,"write_atomic") as write, \
             patch.object(rollout.web,"launch") as launch:
            stage=Path("/run/fi-awg-subscription.test1234")
            rollout.recover_existing_subscription_worker(stage)
            verify.assert_called_once_with(stage)
            run.assert_called_once_with(["systemctl","start",rollout.UNIT],timeout=38)
            write.assert_not_called()
            launch.assert_not_called()

    def test_existing_worker_active_is_noop(self):
        with patch.object(rollout,"verify_existing_subscription_worker"), \
             patch.object(rollout,"active",return_value=True), \
             patch.object(rollout,"show",side_effect=lambda p:{"SubState":"running","MainPID":"42"}[p]), \
             patch.object(rollout,"cmd") as run:
            rollout.recover_existing_subscription_worker(Path("/unused"))
            run.assert_not_called()

    def test_failed_existing_worker_preflight_does_not_start(self):
        with patch.object(rollout,"verify_existing_subscription_worker",side_effect=rollout.Blocked("drift")), \
             patch.object(rollout,"cmd") as run:
            with self.assertRaises(rollout.Blocked):
                rollout.recover_existing_subscription_worker(Path("/unused"))
            run.assert_not_called()

    def test_worker_that_exits_after_start_is_not_reported_recovered(self):
        with patch.object(rollout,"verify_existing_subscription_worker"), \
             patch.object(rollout,"active",side_effect=[False,False]), \
             patch.object(rollout,"show",return_value="failed"), \
             patch.object(rollout,"cmd") as run, patch.object(rollout.time,"sleep"):
            with self.assertRaises(rollout.Blocked):
                rollout.recover_existing_subscription_worker(Path("/unused"))
            run.assert_called_once_with(["systemctl","start",rollout.UNIT],timeout=38)

    def test_already_selected_release_routes_to_recovery_not_old_cutover(self):
        with patch.object(rollout,"show",return_value=str(rollout.NEW_RELEASE)), \
             patch.object(rollout,"recover_existing_subscription_worker") as recover, \
             patch.object(rollout,"preflight") as old_preflight:
            rollout.activate(Path("/unused"))
            recover.assert_called_once_with(Path("/unused"))
            old_preflight.assert_not_called()


    def test_existing_lock_mode_is_repaired_on_same_inode(self):
        import stat
        from types import SimpleNamespace
        real_fstat=os.fstat
        def root_stat(fd):
            s=real_fstat(fd)
            return SimpleNamespace(st_uid=0,st_mode=s.st_mode,st_nlink=s.st_nlink,
                                   st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino)
        with tempfile.TemporaryDirectory() as d:
            lock=Path(d)/"activation.lock"
            lock.touch()
            lock.chmod(0o644)
            before=lock.stat().st_ino
            with patch.object(rollout,"LOCK",lock), patch.object(os,"geteuid",return_value=0), patch.object(os,"fstat",side_effect=root_stat):
                fd=rollout.acquire_activation_lock()
                try:
                    self.assertEqual(lock.stat().st_ino,before)
                    self.assertEqual(stat.S_IMODE(lock.stat().st_mode),0o600)
                    other=os.open(lock,os.O_RDWR)
                    try:
                        with self.assertRaises(BlockingIOError):
                            rollout.fcntl.flock(other,rollout.fcntl.LOCK_EX|rollout.fcntl.LOCK_NB)
                    finally:
                        os.close(other)
                finally:
                    os.close(fd)

    def test_busy_lock_is_not_modified_or_removed(self):
        import stat
        from types import SimpleNamespace
        real_fstat=os.fstat
        def root_stat(fd):
            s=real_fstat(fd)
            return SimpleNamespace(st_uid=0,st_mode=s.st_mode,st_nlink=s.st_nlink,
                                   st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino)
        with tempfile.TemporaryDirectory() as d:
            lock=Path(d)/"activation.lock"
            lock.touch()
            lock.chmod(0o644)
            holder=os.open(lock,os.O_RDWR)
            try:
                rollout.fcntl.flock(holder,rollout.fcntl.LOCK_EX)
                with patch.object(rollout,"LOCK",lock), patch.object(os,"geteuid",return_value=0), patch.object(os,"fstat",side_effect=root_stat):
                    with self.assertRaisesRegex(rollout.Blocked,"activation lock busy"):
                        rollout.acquire_activation_lock()
                self.assertEqual(stat.S_IMODE(lock.stat().st_mode),0o644)
            finally:
                os.close(holder)

    def test_untrusted_lock_objects_are_never_repaired(self):
        from types import SimpleNamespace
        real_fstat=os.fstat
        def root_stat(fd):
            s=real_fstat(fd)
            return SimpleNamespace(st_uid=0,st_mode=s.st_mode,st_nlink=s.st_nlink,
                                   st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino)
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"target"
            target.write_bytes(b"")
            target.chmod(0o644)
            lock=Path(d)/"activation.lock"
            with patch.object(rollout,"LOCK",lock), patch.object(os,"geteuid",return_value=0), patch.object(os,"fstat",side_effect=root_stat):
                lock.symlink_to(target)
                with self.assertRaisesRegex(rollout.Blocked,"activation lock open failed"):
                    rollout.acquire_activation_lock()
                lock.unlink()
                os.link(target,lock)
                with self.assertRaisesRegex(rollout.Blocked,"activation lock unsafe object"):
                    rollout.acquire_activation_lock()
                lock.unlink()
                lock.write_bytes(b"unexpected data")
                with self.assertRaisesRegex(rollout.Blocked,"activation lock unsafe object"):
                    rollout.acquire_activation_lock()
                self.assertEqual(lock.read_bytes(),b"unexpected data")

    def test_nonroot_owned_lock_is_not_modified(self):
        from types import SimpleNamespace
        real_fstat=os.fstat
        def foreign_stat(fd):
            s=real_fstat(fd)
            return SimpleNamespace(st_uid=1000,st_mode=s.st_mode,st_nlink=s.st_nlink,
                                   st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino)
        with tempfile.TemporaryDirectory() as d:
            lock=Path(d)/"activation.lock"
            lock.touch()
            with patch.object(rollout,"LOCK",lock), patch.object(os,"geteuid",return_value=0), patch.object(os,"fstat",side_effect=foreign_stat), patch.object(os,"fchmod") as chmod:
                with self.assertRaisesRegex(rollout.Blocked,"activation lock owner"):
                    rollout.acquire_activation_lock()
                chmod.assert_not_called()

if __name__=="__main__":unittest.main()

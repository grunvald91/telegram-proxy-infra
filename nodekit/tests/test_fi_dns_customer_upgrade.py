import tempfile
import unittest
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import fi_dns_customer_upgrade as upgrade

class RuntimeSwitch(unittest.TestCase):
    def test_failed_restart_restores_previous_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp)
            target=Path("/opt/mnebyvpn-fi-dns-customers-v2-test")
            with patch.object(upgrade,"candidate",return_value=target), \
                 patch.object(upgrade,"read",return_value=upgrade.override(upgrade.OLD)), \
                 patch.object(upgrade,"verify"), patch.object(upgrade,"install"), \
                 patch.object(upgrade,"immutable"), patch.object(upgrade,"atomic_replace"), \
                 patch.object(upgrade.subprocess,"run"), \
                 patch.object(upgrade,"restart",side_effect=RuntimeError("test")), \
                 patch.object(upgrade,"rollback") as rollback:
                with self.assertRaises(RuntimeError):
                    upgrade.switch(stage)
                rollback.assert_called_once_with(stage)

    def test_foreign_override_blocks_before_mutation(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(upgrade,"candidate",return_value=Path("/opt/candidate")), \
             patch.object(upgrade,"read",return_value=b"other"), \
             patch.object(upgrade,"install") as install:
            with self.assertRaisesRegex(RuntimeError,"unexpected_previous_override"):
                upgrade.switch(Path(tmp))
            install.assert_not_called()

    def test_trial_snapshot_prevents_legacy_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp)
            (stage/upgrade.PENDING).write_bytes(b"1")
            with patch.object(upgrade,"read",return_value=b"1"), \
                 patch.object(upgrade,"candidate",return_value=Path("/opt/candidate")), \
                 patch.object(upgrade,"load",return_value={"grants":[{"state":"ACTIVE_TRIAL"}]}), \
                 patch.object(upgrade,"atomic_replace") as replace:
                with self.assertRaisesRegex(RuntimeError,"rollback_trial_published"):
                    upgrade.rollback(stage)
                replace.assert_not_called()

import hashlib,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,Mock
from test_enrollment_stage import target
from replacement_xray_bundle import build
from replacement_xray_supervisor import Supervisor,unit_source
class Tests(unittest.TestCase):
    def test_bundle_import(self):
        with tempfile.TemporaryDirectory() as folder:
            t=target();root=Path(folder)/"bundle";m=build(t,root)
            for name,digest in m["files"].items():self.assertEqual(hashlib.sha256((root/name).read_bytes()).hexdigest(),digest)
            self.assertFalse(m["publicActivation"]);self.assertNotIn("[Install]",unit_source(t["node_id"]))
            subprocess.run(["/usr/bin/python3","-c","import replacement_xray_supervisor"],cwd=root/"runtime",check=True,capture_output=True)
    def test_no_restart_on_same_membership_and_stop_on_expiry(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);child=Mock();child.poll.return_value=None
            spawn=Mock(return_value=child);runner=Mock()
            ctx=(None,root)
            s=Supervisor(ctx,popen=spawn,runner=runner,now=lambda:100)
            with patch("replacement_xray_supervisor.current",return_value={"inbounds":[]}),patch("replacement_xray_supervisor.protected_read",side_effect=lambda p,*a:p.read_bytes()):
                self.assertTrue(s.step());self.assertTrue(s.step());self.assertEqual(spawn.call_count,1)
            with patch("replacement_xray_supervisor.current",side_effect=ValueError("Expired")):
                self.assertFalse(s.step());child.terminate.assert_called_once();self.assertIsNone(s.child)

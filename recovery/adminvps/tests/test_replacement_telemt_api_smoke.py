from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from test_replacement_telemt_smoke import Fake, VALID, TARGET
import replacement_telemt_api_smoke as api
import runner_telemt_api_canary as runner

class Tests(unittest.TestCase):
    def test_only_ephemeral_authenticated_config(self):
        c=tomllib.loads(api.api_config(TARGET["stage_hostname"],"a"*64).decode())
        self.assertEqual(c["server"]["api"]["listen"],"127.0.0.1:9096")
        self.assertEqual(c["server"]["api"]["auth_header"],"Bearer "+"a"*64)
        self.assertEqual(c["access"]["user_enabled"],{"smoke_disabled":False})
        self.assertEqual(c["server"]["listeners"],[{"ip":"127.0.0.1"}])
        for v in ("", "short", 'a'*63+'"'):
            with self.assertRaises(ValueError):api.api_config(TARGET["stage_hostname"],v)

    def test_owned_ports_and_no_external_listener(self):
        rows=[VALID.split(),VALID.replace("9447","9096").split()]
        self.assertTrue(api.ready(rows,"123"))
        for bad in ([rows[0]], [rows[0], VALID.replace("9447","9096").replace("127.0.0.1","0.0.0.0").split()]):
            if len(bad)==1:self.assertFalse(api.ready(bad,"123"))
            else:
                with self.assertRaises(ValueError):api.ready(bad,"123")

    def test_only_exact_unix_forward(self):
        cmd=runner.ssh_command({"ssh_ipv4":"8.8.8.8"},Path("/tmp/key"),Path("/tmp/known"),"/run/mneby-clean-telemt.Abcd1234","a"*64,Path("/tmp/private/s.sock"))
        self.assertEqual(cmd[cmd.index("-L")+1],"/tmp/private/s.sock:127.0.0.1:9096")
        self.assertIn("StrictHostKeyChecking=yes",cmd)
        self.assertIn("StreamLocalBindMask=0177",cmd)
        self.assertNotIn("-R",cmd)
        with self.assertRaises(ValueError):runner.ssh_command({"ssh_ipv4":"8.8.8.8"},Path("/tmp/key"),Path("/tmp/known"),"/run/bad; x","a"*64,Path("/tmp/s.sock"))

    def test_hold_cleanup_after_success_and_controller_failure(self):
        for done in (True,False):
            fake=Fake(VALID+"\n"+VALID.replace("9447","9096"))
            # Static root-owned credential is delivered by systemd; the mock
            # need not execute the wrapper or expose the synthetic token.
            old=fake.__call__
            def adjust(args,**kw):
                if args[0]=="systemd-run":
                    fake.calls.append(args);fake.started=True
                    fake.work=Path(args[-1]).parent
                    file=fake.work/"config.toml"
                    self.assertEqual(file.stat().st_mode&0o777,0o600)
                    from types import SimpleNamespace
                    return SimpleNamespace(returncode=0,stdout="",stderr="")
                return old(args,**kw)
            with tempfile.TemporaryDirectory() as folder:
                with patch.object(api,"validate_stage",return_value=b"mock"), patch.object(api,"safe_dir"):
                    notices=[]
                    if done:
                        result=api.hold(TARGET,"a"*64,"b"*64,notify=lambda:notices.append(1),done=lambda:done,
                                        runner=adjust,base=Path(folder))
                        self.assertTrue(result["cleanup_confirmed"])
                    else:
                        with self.assertRaisesRegex(ValueError,"controller result"):
                            api.hold(TARGET,"a"*64,"b"*64,notify=lambda:notices.append(1),done=lambda:done,
                                     runner=adjust,base=Path(folder))
                    self.assertEqual(notices,[1])
                    self.assertTrue(fake.stopped)
                    self.assertFalse(fake.work.exists())

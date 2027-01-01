import sys
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "recovery/adminvps"), str(ROOT / "nodekit")]
import replacement_telemt_smoke as smoke

HOST = "rebuild-fi-test1234.mnebyvpn.site"
TARGET = {"node_id": "rebuild-fi-test1234", "stage_hostname": HOST}
VALID = "tcp LISTEN 0 4096 127.0.0.1:9447 0.0.0.0:* users:((\"telemt\",pid=123,fd=9))"


class Fake:
    def __init__(self, row=VALID, cleanup=True):
        self.row = row
        self.cleanup = cleanup
        self.started = self.stopped = False
        self.calls = []
        self.work = None

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        out = ""
        if args[0] == "findmnt":
            out = "rw,relatime\n"
        elif args[0] == "ss":
            out = self.row if self.started and not self.stopped else ""
        elif args[0] == "systemd-run":
            self.started = True
            self.work = Path(args[-1]).parent
            self.config = tomllib.loads(Path(args[-1]).read_text())
        elif args[0:2] == ["systemctl", "stop"]:
            self.stopped = True
        elif "--property=ActiveState" in args:
            out = "active"
        elif "--property=MainPID" in args:
            out = "123"
        elif "--property=LoadState,ActiveState,MainPID" in args:
            out = "LoadState=not-found\nMainPID=0\n" if self.cleanup else "LoadState=loaded\nMainPID=123\nActiveState=active\n"
        else:
            raise AssertionError(args)
        return SimpleNamespace(returncode=0, stdout=out, stderr="")


class Tests(unittest.TestCase):
    def test_config_only_random_disabled_user(self):
        left, right = [tomllib.loads(smoke.disabled_config(HOST).decode()) for _ in range(2)]
        self.assertNotEqual(left["access"]["users"], right["access"]["users"])
        self.assertEqual(left["access"]["user_enabled"], {"smoke_disabled": False})
        self.assertEqual(left["server"]["listeners"], [{"ip": "127.0.0.1"}])
        self.assertFalse(left["server"]["api"]["enabled"])

    def simulate(self, fake):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(smoke, "validate_stage", return_value=b"synthetic"), patch.object(smoke, "safe_dir"):
                result = smoke.smoke(TARGET, "a"*64, runner=fake, base=Path(folder))
                self.assertFalse(fake.work.exists())
                return result

    def test_bounded_smoke_then_cleanup(self):
        fake = Fake()
        result = self.simulate(fake)
        self.assertTrue(result["cleanup_confirmed"])
        self.assertFalse(result["users_enabled"])
        self.assertFalse(result["public_listener_enabled"])
        self.assertFalse(result["customer_publication"])
        self.assertTrue(fake.stopped)
        launch = next(x for x in fake.calls if x[0] == "systemd-run")
        self.assertIn("--property=DynamicUser=yes", launch)
        self.assertIn("--property=RuntimeMaxSec=65s", launch)
        self.assertIn("--property=StandardOutput=null", launch)
        self.assertIn("--property=StandardError=null", launch)

    def test_reject_external_and_unowned(self):
        for row in (VALID.replace("127.0.0.1", "0.0.0.0"), VALID.replace("pid=123", "pid=999"), VALID.replace("tcp LISTEN", "udp UNCONN")):
            fake = Fake(row)
            with self.assertRaises(smoke.SmokeError):
                self.simulate(fake)
            self.assertTrue(fake.stopped)

    def test_cleanup_failure_retains_generated_files(self):
        fake = Fake(cleanup=False)
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(smoke, "validate_stage", return_value=b"synthetic"), patch.object(smoke, "safe_dir"):
                with self.assertRaisesRegex(smoke.SmokeError, "cleanup unconfirmed"):
                    smoke.smoke(TARGET, "a"*64, runner=fake, base=Path(folder))
                self.assertTrue(fake.work.exists())

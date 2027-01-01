import contextlib
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock,patch
import base64
from test_replacement_awg_egress import FakeNet
from test_enrollment_stage import target
from amneziawg_stage import make_config
import replacement_awg_units as units
import replacement_awg_egress as egress
import replacement_awg_guard as guard

class FakeHost(FakeNet):
    def __init__(self,forward):
        super().__init__(forward)
        self.present=False
        self.fail_up=False
        self.fail_down=False
        self.fail_delete=False
        self.legacy_active=False
    def __call__(self,args,**kwargs):
        if args[0] in ("iptables","sysctl"):
            return super().__call__(args,**kwargs)
        self.calls.append(args)
        rc=0;out=""
        if args==["ip","-j","link","show"]:
            out='[{"ifname":"lo"},{"ifname":"awg0"}]' if self.present else '[{"ifname":"lo"}]'
        elif args[:3]==["systemctl","is-active","--quiet"]:
            rc=0 if self.legacy_active and "nodekit" in args[-1] else 3
        elif args==["ip","link","delete","dev","awg0"]:
            if self.fail_delete:rc=1
            else:self.present=False
        elif args[0].endswith("/awg-quick") and args[1]=="up":
            self.present=True
            if self.fail_up:rc=1
        elif args[0].endswith("/awg-quick") and args[1]=="down":
            if self.fail_down:rc=1
            else:self.present=False
        else:raise AssertionError(args)
        if rc and kwargs.get("check",True):raise subprocess.CalledProcessError(rc,args)
        return subprocess.CompletedProcess(args,rc,out,"")

class ReplacementUnits(unittest.TestCase):
    def fixture(self,folder):
        root=Path(folder);node=root/target()["node_id"];(node/"amneziawg").mkdir(parents=True)
        config=node/"amneziawg"/"awg0.conf";key=base64.b64encode(b"k"*32).decode()
        config.write_text(make_config(key,key,address="10.73.93.1/24"))
        approved={"approved_pool":"10.73.93.0/24","approved_egress":"ens3",
                  "approved_config_sha256":hashlib.sha256(config.read_bytes()).hexdigest(),
                  "approved_binary_hashes":{n:"a"*64 for n in units.runtime.policy.BINARIES}}
        forward=root/"forward";forward.write_text("0\n")
        return root,node,config,approved,FakeHost(forward)

    def test_guard_stays_while_egress_is_removed_and_rejects_order_drift(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,config,approval,host=self.fixture(folder)
            guard.install(node,runner=host)
            guard.verify(node,runner=host)
            with patch.object(egress,"lock",return_value=contextlib.nullcontext()),patch.object(egress,"protected_read",side_effect=lambda p,*args:p.read_bytes()),patch.object(egress.runtime,"validate",return_value=approval),patch.object(egress,"require_running"):
                egress.up(node,run=root,forward=host.forward,runner=host)
                guard.verify(node,approval=approval,runner=host)
                egress.down(node,run=root,forward=host.forward,runner=host)
            guard.verify(node,runner=host)
            host.rules.insert(0,("filter","FORWARD",["-j","ACCEPT"]))
            with self.assertRaises(ValueError):guard.verify(node,runner=host)
            host.rules.pop(0);guard.remove(node,runner=host)
            self.assertEqual(host.rules,[("filter","INPUT",["-p","tcp","--dport","22","-j","ACCEPT"])])

    def test_lifecycle_up_guard_before_interface_then_down(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,config,approval,host=self.fixture(folder)
            with patch.object(units,"lock",return_value=contextlib.nullcontext()),patch.object(units,"protected_read",side_effect=lambda p,*args:p.read_bytes()),patch.object(units.runtime,"validate",return_value=approval),patch.object(units.runtime,"verify_binaries"):
                result=units.up(node,run=root,runner=host)
                self.assertTrue(result["interface_active"])
                self.assertTrue(host.present)
                up_index=next(i for i,c in enumerate(host.calls) if c[0].endswith("/awg-quick") and c[1]=="up")
                self.assertTrue(any("-I" in c and "DROP" in c for c in host.calls[:up_index]))
                guard.verify(node,runner=host)
                self.assertTrue(units.marker_path(node,root).exists())
                units.down(node,run=root,runner=host)
                self.assertFalse(host.present)
                self.assertFalse(guard.owned(node,host))
                self.assertFalse(units.marker_path(node,root).exists())

    def test_failed_partial_up_and_changed_config_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,config,approval,host=self.fixture(folder)
            with patch.object(units,"lock",return_value=contextlib.nullcontext()),patch.object(units,"protected_read",side_effect=lambda p,*args:p.read_bytes()),patch.object(units.runtime,"validate",return_value=approval),patch.object(units.runtime,"verify_binaries"):
                host.fail_up=True
                with self.assertRaises(subprocess.CalledProcessError):units.up(node,run=root,runner=host)
                self.assertFalse(host.present);self.assertFalse(guard.owned(node,host))
                host.fail_up=False;units.up(node,run=root,runner=host)
                config.write_text(config.read_text()+"PostUp = unreviewed\n")
                host.calls.clear()
                units.down(node,run=root,runner=host)
                self.assertFalse(any(c[0].endswith("/awg-quick") for c in host.calls))
                self.assertIn(["ip","link","delete","dev","awg0"],host.calls)
                self.assertFalse(host.present)
                # Unknown interface is never deleted by cleanup.
                host.present=True;host.calls.clear()
                with self.assertRaises(ValueError):units.down(node,run=root,runner=host)
                self.assertNotIn(["ip","link","delete","dev","awg0"],host.calls)

    def test_failed_teardown_retains_guard_and_owner_marker(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,config,approval,host=self.fixture(folder)
            with patch.object(units,"lock",return_value=contextlib.nullcontext()),patch.object(units,"protected_read",side_effect=lambda p,*args:p.read_bytes()),patch.object(units.runtime,"validate",return_value=approval),patch.object(units.runtime,"verify_binaries"):
                units.up(node,run=root,runner=host)
                host.fail_down=host.fail_delete=True
                with self.assertRaises(ValueError):units.down(node,run=root,runner=host)
                self.assertTrue(guard.owned(node,host));self.assertTrue(units.marker_path(node,root).exists())

    def test_unit_install_only_and_dependency_order(self):
        node=target()["node_id"];sources=units.unit_sources()
        self.assertEqual(len(sources),3)
        self.assertIn("PartOf=mnebyvpn-replacement-awg-watchdog@%i.service",sources[units.PREFIX+"@.service"])
        self.assertIn("BindsTo=mnebyvpn-replacement-awg@%i.service",sources[units.PREFIX+"-watchdog@.service"])
        self.assertIn("ExecStopPost=-/usr/bin/python3",sources[units.PREFIX+"-watchdog@.service"])
        self.assertIn("BindsTo=mnebyvpn-replacement-awg-watchdog@%i.service",sources[units.PREFIX+"-egress@.service"])
        runner=Mock(side_effect=lambda args,**kw:subprocess.CompletedProcess(args,0 if "daemon-reload" in args else 3,"",""))
        with patch.object(units,"protected_dir"),patch.object(units,"write_unit") as write:
            r=units.install_units(node,install=True,runner=runner)
            self.assertFalse(r["started"]);self.assertFalse(r["enabled"])
            self.assertEqual(write.call_count,3)
            self.assertFalse(any(c.args[0][1] in ("start","enable","restart") for c in runner.call_args_list))
            runner.reset_mock();write.reset_mock()
            units.install_units(node,install=False,runner=runner)
            self.assertFalse(any("daemon-reload" in c.args[0] for c in runner.call_args_list))
            self.assertEqual(write.call_count,3)

if __name__=="__main__":
    unittest.main()

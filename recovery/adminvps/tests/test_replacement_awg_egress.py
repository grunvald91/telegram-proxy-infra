import contextlib
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from test_enrollment_stage import target
import replacement_awg_egress as egress

class FakeNet:
    def __init__(self,forward):
        self.forward=forward
        self.rules=[("filter","INPUT",["-p","tcp","--dport","22","-j","ACCEPT"])]
        self.calls=[]
        self.fail_insert_at=None
        self.inserts=0
    def __call__(self,args,**kwargs):
        self.calls.append(args)
        if args[0]=="sysctl":
            self.forward.write_text(args[-1][-1]+"\n");return subprocess.CompletedProcess(args,0,"","")
        assert args[:3]==["iptables","-w","5"]
        table,op,chain=args[4:7];opts=args[7:];rule=(table,chain,opts)
        rc=0;out=""
        if op=="-S":
            out="\n".join(shlex.join(["-A",c,*a]) for t,c,a in self.rules if t==table and c==chain)
        elif op=="-I":
            self.inserts+=1
            if self.inserts==self.fail_insert_at:rc=1
            else:self.rules.insert(0,(table,chain,opts[1:]))
        elif op=="-D":
            if rule in self.rules:self.rules.remove(rule)
            else:rc=1
        elif op=="-C":rc=0 if rule in self.rules else 1
        else:raise AssertionError(args)
        if rc and kwargs.get("check",True):raise subprocess.CalledProcessError(rc,args)
        return subprocess.CompletedProcess(args,rc,out,"")

class ReplacementEgress(unittest.TestCase):
    def setup_fake(self,folder):
        root=Path(folder);node=root/target()["node_id"];forward=root/"forward"
        forward.write_text("0\n")
        network=FakeNet(forward)
        approval={"approved_pool":"10.73.93.0/24","approved_egress":"ens3"}
        return root,node,forward,network,approval

    def test_scoped_up_idempotent_down_and_prior_forward(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,forward,network,approval=self.setup_fake(folder)
            for previous in ("0","1"):
                forward.write_text(previous)
                with patch.object(egress,"lock",return_value=contextlib.nullcontext()),patch.object(egress,"protected_read",side_effect=lambda p,*args:p.read_bytes()),patch.object(egress.runtime,"validate",return_value=approval),patch.object(egress,"require_running"),patch.object(egress.guard,"verify"):
                    expected=egress.rules(node,approval["approved_pool"],approval["approved_egress"])
                    self.assertTrue(egress.up(node,run=root,forward=forward,runner=network)["network_enabled"])
                    self.assertEqual(len(egress.owned_rules(node,network)),4)
                    self.assertEqual(forward.read_text().strip(),"1")
                    self.assertTrue(egress.up(node,run=root,forward=forward,runner=network)["already_up"])
                    self.assertIn(("-s","10.73.93.0/24"),[tuple(a[i:i+2]) for _,_,a in expected for i in range(len(a)-1)])
                    self.assertTrue(egress.down(node,run=root,forward=forward,runner=network)["rolled_back"])
                    self.assertEqual(forward.read_text().strip(),previous)
                    self.assertEqual(network.rules,[("filter","INPUT",["-p","tcp","--dport","22","-j","ACCEPT"])])

    def test_partial_failure_and_orphan_cleanup_without_approval(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,forward,network,approval=self.setup_fake(folder)
            with patch.object(egress,"lock",return_value=contextlib.nullcontext()),patch.object(egress,"protected_read",side_effect=lambda p,*args:p.read_bytes()),patch.object(egress.runtime,"validate",return_value=approval),patch.object(egress,"require_running"),patch.object(egress.guard,"verify"):
                network.fail_insert_at=2
                with self.assertRaises(subprocess.CalledProcessError):
                    egress.up(node,run=root,forward=forward,runner=network)
                self.assertFalse(egress.owned_rules(node,network))
                self.assertEqual(forward.read_text().strip(),"0")
                self.assertFalse(egress.paths(node,root)[1].exists())
                network.fail_insert_at=None
                egress.up(node,run=root,forward=forward,runner=network)
                owned=egress.owned_rules(node,network)
                network.rules.append(owned[0])
                # Wrongly duplicated rules are cleaned, but unrelated rule stays.
                with self.assertRaises(ValueError):egress.up(node,run=root,forward=forward,runner=network)
                self.assertFalse(egress.owned_rules(node,network))
                network.rules.extend(owned)
                egress.paths(node,root)[1].write_text("broken")
                with patch.object(egress.runtime,"validate",side_effect=ValueError("bad signature")),self.assertRaises(ValueError):
                    egress.down(node,run=root,forward=forward,runner=network)
                self.assertFalse(egress.owned_rules(node,network))
                self.assertEqual(len(network.rules),1)
                self.assertTrue(egress.paths(node,root)[1].exists())

    def test_bad_pool_and_no_watchdog_never_add_rules(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,forward,network,approval=self.setup_fake(folder)
            with patch.object(egress,"lock",return_value=contextlib.nullcontext()),patch.object(egress.runtime,"validate",return_value=approval|{"approved_pool":"10.73.91.0/24"}),self.assertRaises(ValueError):
                egress.up(node,run=root,forward=forward,runner=network)
            with patch.object(egress,"lock",return_value=contextlib.nullcontext()),patch.object(egress.runtime,"validate",return_value=approval),patch.object(egress,"require_running",side_effect=ValueError("watchdog down")),self.assertRaises(ValueError):
                egress.up(node,run=root,forward=forward,runner=network)
            self.assertEqual(network.calls,[])

if __name__=="__main__":
    unittest.main()

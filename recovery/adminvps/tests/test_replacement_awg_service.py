import contextlib
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock,patch

from test_enrollment_stage import target
from test_replacement_awg_grants import NOW,KEY,approval,command
import replacement_awg_service as service

class ReplacementService(unittest.TestCase):
    def fixture(self,root):
        t=target();node=root/t["node_id"];(node/"amneziawg").mkdir(parents=True)
        policy=service.lease.LeasePolicy(node.name,approval(t))
        req=command(t)
        return node,policy,req,policy.transition(policy.empty(),req,NOW)

    def test_sync_exact_live_allowed_ips_and_inactive_block(self):
        with tempfile.TemporaryDirectory() as name:
            node,p,req,state=self.fixture(Path(name))
            conf=b"peerless signed config"
            a=approval(target())|{"approved_config_sha256":hashlib.sha256(conf).hexdigest()}
            def runner(argv,**kwargs):
                if argv[:2]==["systemctl","is-active"]:
                    return subprocess.CompletedProcess(argv,0,"","")
                if argv[1]=="strip":
                    return subprocess.CompletedProcess(argv,0,"[Interface]\nPrivateKey = key\nHeaderProtectionKey = header\n","")
                if argv[1]=="syncconf":
                    self.assertEqual(argv[2],"awg0")
                    self.assertIn("AllowedIPs = 10.73.93.2/32",Path(argv[3]).read_text())
                    self.assertEqual(Path(argv[3]).stat().st_mode&0o777,0o600)
                    return subprocess.CompletedProcess(argv,0,"","")
                if argv[1:]==["show","awg0","allowed-ips"]:
                    return subprocess.CompletedProcess(argv,0,KEY+"\t10.73.93.2/32\n","")
                self.fail(str(argv))
            with patch.object(service,"protected_read",return_value=conf):
                self.assertEqual(service.synchronize(node,p,a,state,NOW,runner=runner),p.active_peers(state,NOW))
                self.assertEqual(list((node/"amneziawg").glob(".replacement-sync-*")),[])
                with self.assertRaises(ValueError):service.synchronize(node,p,a|{"approved_config_sha256":"f"*64},state,NOW,runner=runner)
            calls=[]
            def inactive(argv,**kwargs):
                calls.append(argv);return subprocess.CompletedProcess(argv,1,"","")
            with self.assertRaises(ValueError):service.synchronize(node,p,a,state,NOW,runner=inactive)
            self.assertTrue(all(c[:2]==["systemctl","is-active"] for c in calls))

    def test_apply_ack_only_after_persist_and_live_check_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            node,p,req,state=self.fixture(Path(folder));cmd=node/"command.json"
            a=approval(target())
            def clock(*args,**kwargs):return Mock(now=lambda:NOW)
            def runner(argv,**kwargs):self.fail("Unexpected live call "+repr(argv))
            with patch.object(service,"LedgerLock",return_value=contextlib.nullcontext()),patch.object(service,"admit",return_value=(p,a)),patch.object(service,"require_running"),patch.object(service,"OfflineClock",side_effect=clock),patch.object(service,"load_state",return_value=p.empty()),patch.object(service,"protected_read",return_value=json.dumps(req).encode()),patch.object(service,"verify_signature"),patch.object(service,"pinned_controller_key",return_value=node/"controller"),patch.object(service,"save_state") as save,patch.object(service,"synchronize") as sync,patch.object(service,"signed_node_receipt") as receipt,patch.object(service,"fail_closed") as fail:
                order=[]
                save.side_effect=lambda *args:order.append("persist")
                sync.side_effect=lambda *args,**kwargs:order.append("sync") or p.active_peers(state,NOW)
                receipt.side_effect=lambda *args,**kwargs:order.append("ack") or {"signed":"fixture"}
                result=service.apply(node,cmd,runner=runner)
                self.assertEqual(order,["persist","sync","ack"])
                self.assertEqual(result["node_receipt"],{"signed":"fixture"})
                fail.assert_not_called()
                order.clear();receipt.reset_mock()
                sync.side_effect=ValueError("peer mismatch")
                with self.assertRaises(ValueError):service.apply(node,cmd,runner=runner)
                receipt.assert_not_called();fail.assert_called_once()
                save.reset_mock();fail.reset_mock()
                with patch.object(service,"protected_read",return_value=json.dumps(req|{"clientIpv4":"10.73.91.2"}).encode()),self.assertRaises(ValueError):
                    service.apply(node,cmd,runner=runner)
                save.assert_not_called();fail.assert_not_called()

    def test_watchdog_reconciles_expiration_and_stops_on_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            node,p,req,state=self.fixture(Path(folder));a=approval(target())
            now=iter([NOW,NOW+61]);times=iter([0,0,1])
            class Stop(Exception):pass
            sleeper=Mock(side_effect=[None,Stop()])
            with patch.object(service,"LedgerLock",return_value=contextlib.nullcontext()),patch.object(service,"admit",return_value=(p,a)),patch.object(service,"require_running"),patch.object(service,"OfflineClock",return_value=Mock(now=lambda:next(now))),patch.object(service,"load_state",return_value=state),patch.object(service,"synchronize") as sync,patch.object(service,"fail_closed") as close:
                views=[]
                sync.side_effect=lambda node,policy,approval,table,ts,**kw:views.append(policy.active_peers(table,ts))
                with self.assertRaises(Stop):service.watchdog(node,sleeper=sleeper,monotonic=lambda:next(times))
                self.assertEqual(views,[p.active_peers(state,NOW),[]]);close.assert_called_once()

    def test_state_permissions_and_full_capacity_size(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);node,p,req,state=self.fixture(root)
            path=node/"amneziawg/replacement-peer-grants.json"
            service.save_state(path,state)
            self.assertEqual(json.loads(path.read_text()),state)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            with patch.object(service,"protected_read",side_effect=lambda p,max_bytes:p.read_bytes()):
                self.assertEqual(service.load_state(node,p),state)
            import uuid,base64
            state=p.empty()
            for n in range(250):
                uid=str(uuid.UUID(int=n+1))
                state["grants"][uid]={"revision":1000000000,"peerPublicKey":base64.b64encode((n+1).to_bytes(32,"big")).decode(),"clientIpv4":f"10.73.93.{n+2}","enabled":True,"expiresAt":req["expiresAt"]}
            p.check_state(state)
            with patch.object(service,"protected_read",side_effect=lambda p,max_bytes:p.read_bytes()):
                service.save_state(path,state)
                self.assertEqual(len(service.load_state(node,p)["grants"]),250)
                self.assertLess(path.stat().st_size,service.lease.MAX_LEDGER_BYTES)

if __name__=="__main__":
    unittest.main()

"""Real FI217 production AWG canary requires observed external bytes and signed ACKs."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import fi_awg_live_customer_e2e as m

class ProductionCanaryTests(unittest.TestCase):
    def test_only_canonical_production_test_ip_and_public_key(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"request"
            data={"op":"grant","entitlementId":"11111111-2222-4333-8444-555555555555",
                  "peerPublicKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
                  "clientIpv4":"10.73.91.253"}
            path.write_text(json.dumps(data))
            with patch.object(m.trust,"protected",side_effect=lambda p,limit:p.read_bytes()):
                self.assertEqual(m.read_request(path),data)
                data["clientIpv4"]="10.73.91.254"
                path.write_text(json.dumps(data))
                with self.assertRaises(m.Blocked):m.read_request(path)
                data["clientIpv4"]=m.CLIENT_IP
                data["op"]="fake"
                path.write_text(json.dumps(data))
                with self.assertRaises(m.Blocked):m.read_request(path)

    def test_database_proof_requires_actual_signed_receipts(self):
        source=(Path(__file__).parents[1]/"fi_awg_live_customer_e2e.py").read_text()
        for check in ("verify_receipt(entry,applied)","GET DIAGNOSTICS affected=ROW_COUNT",
                      "affected<>1","ext[k] is not True","egressIp","state='verified'",
                      "clock_timestamp()","node_receipt"):
            self.assertIn(check,source)
        self.assertNotIn("vpn_release_flags SET",source)
        self.assertNotIn("systemctl stop",source)
        self.assertNotIn("systemctl start",source)

    def test_signed_synthetic_tombstone_pruning_preserves_real_customer(self):
        import contextlib
        import datetime as dt
        from types import SimpleNamespace
        import awg_peer_grants as grants
        key="AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
        other="AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE="
        test_id="11111111-2222-4333-8444-555555555555"
        paid_id="22222222-3333-4444-8555-666666666666"
        issued=dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=55)
        request={"nodeId":m.NODE,"op":"revoke","entitlementId":test_id,
                 "revision":2,"peerPublicKey":key,"clientIpv4":m.CLIENT_IP,
                 "expiresAt":None,
                 "issuedAt":issued.isoformat(timespec="milliseconds").replace("+00:00","Z"),
                 "nonce":"a"*64,"signature":"A"*86}
        ledger={
            "schema_version":1,"node_id":m.NODE,
            "grants":{
                test_id:{"revision":2,"peerPublicKey":key,"clientIpv4":m.CLIENT_IP,
                         "expiresAt":None,"enabled":False},
                paid_id:{"revision":1,"peerPublicKey":other,"clientIpv4":"10.73.91.2",
                         "expiresAt":(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=5)).isoformat(
                             timespec="milliseconds").replace("+00:00","Z"),"enabled":True},
            },
        }
        recorded=[]
        with patch.object(m.trust,"is_host",return_value=True),\
             patch.object(m,"secure_json",return_value=request),\
             patch.object(m.subprocess,"run",return_value=SimpleNamespace(returncode=0)),\
             patch.object(grants,"LedgerLock",side_effect=lambda node:contextlib.nullcontext()),\
             patch.object(grants,"protected_file",return_value=json.dumps(ledger).encode()),\
             patch.object(grants,"verify_signature"),\
             patch.object(grants,"assert_runtime_peers") as runtime,\
             patch.object(grants,"persist_state",side_effect=lambda p,data:recorded.append(data)):
            m.prune_on_fi(Path("/unused"))
        self.assertEqual(len(recorded),1)
        self.assertEqual(set(recorded[0]["grants"]),{paid_id})
        runtime.assert_called_once()


    def test_old_revoked_synthetic_slot_can_be_retired_without_customer_changes(self):
        import contextlib
        import datetime as dt
        import os
        import time
        from types import SimpleNamespace
        import awg_peer_grants as grants
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            path=root/"amneziawg/peer-grants.json"
            path.parent.mkdir()
            a="11111111-2222-4333-8444-555555555555"
            b="22222222-3333-4444-8555-666666666666"
            material={
                "schema_version":1,"node_id":m.NODE,
                "grants":{
                    a:{"revision":2,"peerPublicKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
                       "clientIpv4":m.CLIENT_IP,"expiresAt":None,"enabled":False},
                    b:{"revision":1,"peerPublicKey":"AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE=",
                       "clientIpv4":"10.73.91.2",
                       "expiresAt":(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=5))
                                  .isoformat(timespec="milliseconds").replace("+00:00","Z"),
                       "enabled":True}
                }
            }
            path.write_text(json.dumps(material))
            old=time.time()-130
            os.utime(path,(old,old))
            saved=[]
            with patch.object(m,"FI",root),\
                 patch.object(m.trust,"is_host",return_value=True),\
                 patch.object(m.subprocess,"run",return_value=SimpleNamespace(returncode=0)),\
                 patch.object(grants,"LedgerLock",side_effect=lambda node:contextlib.nullcontext()),\
                 patch.object(grants,"protected_file",side_effect=lambda fp:fp.read_bytes()),\
                 patch.object(grants,"persist_state",side_effect=lambda fp,data:saved.append(data)),\
                 patch.object(grants,"assert_runtime_peers") as runtime:
                self.assertEqual(m.prune_stale_on_fi(),"PRUNED")
                self.assertEqual(len(saved),1)
                self.assertEqual(set(saved[0]["grants"]),{b})
                runtime.assert_called_once()
                # Revocation just written: replay window is not yet over.
                os.utime(path,None)
                with self.assertRaises(m.Blocked):
                    m.prune_stale_on_fi()
            self.assertEqual(set(material["grants"]),{a,b})

    def test_wrong_or_unsigned_node_receipt_rejected(self):
        cmd={"nodeId":m.NODE,"op":"grant",
             "entitlementId":"11111111-2222-4333-8444-555555555555",
             "revision":1,"peerPublicKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
             "clientIpv4":m.CLIENT_IP,"expiresAt":"2026-11-20T12:30:00.000Z",
             "issuedAt":"2026-11-20T12:27:00.000Z","nonce":"a"*64,
             "signature":"A"*86}
        with self.assertRaises(m.Blocked):
            m.verify_receipt(cmd,{"signed_command_verified":False,"active":False})



class ShellCanaryFailClosedTests(unittest.TestCase):
    script = (Path(__file__).resolve().parents[2] /
              "scripts/fi-awg-real-production-external-e2e.sh").read_text()

    def function(self, name):
        start = self.script.index(name + "(){")
        end = self.script.index("\n}", start) + 2
        return self.script[start:end]

    def shell(self, body):
        import subprocess
        return subprocess.run(['bash','-ce',body], capture_output=True, text=True, timeout=10)

    def test_read_retry_discards_partial_output_and_never_retries_bad_password(self):
        with tempfile.TemporaryDirectory() as work:
            fn=self.function("retry_read")
            r=self.shell(fn + f'\nwork={work!r}\n' + '''
sleep(){ :; }
n=0
probe(){ n=$((n+1)); if [[ $n == 1 ]]; then printf partial; return 3; fi; printf valid; }
retry_read ru probe
''')
            self.assertEqual(r.returncode,0)
            self.assertEqual(r.stdout,'valid')
            self.assertIn('READ_RETRY=ru rc=3',r.stderr)
            r=self.shell(fn + f'\nwork={work!r}\n' + '''
sleep(){ echo UNEXPECTED; }
probe(){ return 5; }
retry_read ru probe
echo BAD
''')
            self.assertEqual(r.returncode,5)
            self.assertNotIn('UNEXPECTED',r.stdout)
            self.assertNotIn('BAD',r.stdout)

    def test_revoke_preserves_errexit_and_aborts_before_success_marker(self):
        with tempfile.TemporaryDirectory() as work:
            Path(work,'request.json').write_text('{}')
            fn=self.function('revoke')
            common=fn+f'\nwork={work!r}\n'+'''
grant_attempted=yes
revoke_applied=no
ru_dir=/run/fi-awg-real-e2e.12345678
fi_dir=/run/fi-awg-real-e2e.87654321
ru(){ :; }
fi_put(){ :; }
fi_node(){ :; }
'''
            fail=self.shell(common+'''
ru_put(){ return 3; }
revoke
echo FALSE_GREEN
''')
            self.assertEqual(fail.returncode,3)
            self.assertNotIn('FALSE_GREEN',fail.stdout)
            success=self.shell(common+'''
ru_put(){ :; }
revoke
[[ $revoke_applied == yes ]]
[[ $- == *e* ]]
false
echo FALSE_GREEN_AFTER_PROOF_FAILURE
''')
            self.assertNotEqual(success.returncode,0)
            self.assertNotIn('FALSE_GREEN_AFTER_PROOF_FAILURE',success.stdout)

    def test_uncertain_grant_is_eligible_for_cleanup_and_stage_is_reported(self):
        self.assertIn('stage=fi_grant_apply\ngrant_attempted=yes\nfi_node', self.script)
        self.assertIn('FI_AWG_E2E_FAILED_STAGE=', self.function('fail_stage'))
        self.assertIn('stage=ru_record_proof\nru ', self.script)
        self.assertIn('stage=fi_preserve_customer_peers\nsleep 50\nfi_node', self.script)

    def test_absence_proof_requires_successful_awg_read(self):
        line=next(l for l in self.script.splitlines() if l.startswith("retry_read fi_revoke_slot fi_node 'ips=$("))
        check=line.removeprefix("retry_read fi_revoke_slot fi_node '").removesuffix("'")
        check=check.replace('/opt/mnebyvpn-amneziawg/awg','fake_awg')
        failed=self.shell('fake_awg(){ return 12; }\n'+check)
        self.assertNotEqual(failed.returncode,0)
        absent=self.shell('fake_awg(){ printf other; }\n'+check)
        self.assertEqual(absent.returncode,0)
        present=self.shell('fake_awg(){ printf 10.73.91.253/32; }\n'+check)
        self.assertNotEqual(present.returncode,0)

    def test_connections_only_reused_in_private_per_host_socket(self):
        for role in ('ru','fi'):
            self.assertIn(f'ControlPath $work/{role}-control', self.script)
            self.assertIn(f'ssh -F "$work/{role}.cfg" -O exit',self.function('close_ssh'))
        self.assertEqual(self.script.count('ControlPersist 120'),2)
        self.assertEqual(self.script.count('StrictHostKeyChecking yes'),2)
        self.assertEqual(self.script.count('ClearAllForwardings yes'),2)
        self.assertIn('mkdir -m 0700 "$work"',self.script)
        self.assertIn("retry_read ru_release_state ru ",self.script)
        self.assertIn("allocation_count=$(retry_read ru_synthetic_slot ru ",self.script)
        for marker in ('stage=fi_grant_apply\ngrant_attempted=yes\nfi_node',
                       'stage=ru_record_proof\nru '):
            self.assertIn(marker,self.script)

    def test_cleanup_without_attempted_grant_has_no_failure_or_revoke(self):
        revoke=self.function('revoke')
        result=self.shell(revoke+'''
grant_attempted=no
revoke_applied=no
ru_dir=/run/fi-awg-real-e2e.12345678
fi_dir=/run/fi-awg-real-e2e.87654321
ru_put(){ echo UNEXPECTED; return 3; }
revoke
echo OK
''')
        self.assertEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),'OK')

if __name__=="__main__":unittest.main()

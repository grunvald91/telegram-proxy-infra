import base64
import datetime as dt
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_enrollment_stage import target, keypair
import replacement_awg_grants as grants

NOW=dt.datetime(2027,1,1,9,tzinfo=dt.timezone.utc).timestamp()
def stamp(t): return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
UID="11111111-2222-4333-8444-555555555555"
UID2="22222222-3333-4444-5555-666666666666"
KEY=base64.b64encode(bytes(range(32))).decode()
KEY2=base64.b64encode(bytes(range(32,64))).decode()

def approval(t):
    return dict(node_id=t["node_id"],production_approval="signed",mode="production",
                source_verified=True,customer_release=False,approved_pool=t["awg_pool"])

def command(t,**changes):
    return dict(nodeId=t["node_id"],op="grant",entitlementId=UID,revision=1,
                peerPublicKey=KEY,clientIpv4="10.73.93.2",expiresAt=stamp(NOW+60),issuedAt=stamp(NOW),
                nonce="a"*64,signature="A"*86)|changes

def sign(req,private,folder):
    message=folder/"message"
    message.write_bytes(grants.common.signed_message(req))
    signature=subprocess.check_output(["openssl","pkeyutl","-sign","-keyform","DER","-inkey",str(private),"-rawin","-in",str(message)])
    return req|{"signature":base64.urlsafe_b64encode(signature).decode().rstrip("=")}

class ReplacementLease(unittest.TestCase):
    def test_pool_bound_ledger_expiry_tombstones(self):
        for region in ("fi","de"):
            t=target(region);policy=grants.LeasePolicy(t["node_id"],approval(t));req=command(t)
            initial=policy.empty();active=policy.transition(initial,req,NOW)
            self.assertEqual(initial["grants"],{})
            self.assertEqual(policy.active_peers(active,NOW),[dict(public_key=KEY,allowed_ips="10.73.93.2/32")])
            self.assertEqual(policy.active_peers(active,NOW+61),[])
            for changes in ({"clientIpv4":"10.73.91.2"},{"clientIpv4":"10.73.94.2"},{"clientIpv4":"10.73.93.1"},{"clientIpv4":"10.73.93.255"},{"clientIpv4":"10.73.93.02"},{"nodeId":"fi-test-01"},{"issuedAt":stamp(NOW-46)},{"expiresAt":stamp(NOW)},{"expiresAt":stamp(NOW+7*86400+1)},{"revision":True},{"peerPublicKey":"A"*43+"="}):
                with self.subTest(changes=changes),self.assertRaises(ValueError): policy.transition(initial,req|changes,NOW)
            for changes in ({},{"revision":2,"clientIpv4":"10.73.93.3"},{"revision":2,"peerPublicKey":KEY2},{"entitlementId":UID2,"peerPublicKey":KEY2},{"entitlementId":UID2,"clientIpv4":"10.73.93.3"}):
                with self.subTest(changes=changes),self.assertRaises(ValueError): policy.transition(active,req|changes,NOW)
            revoked=policy.transition(active,req|{"op":"revoke","revision":2,"expiresAt":None},NOW)
            self.assertEqual(policy.active_peers(revoked,NOW),[])
            self.assertEqual(revoked["grants"][UID]["revision"],2)
            with self.assertRaises(ValueError):policy.transition(revoked,req,NOW)
            with self.assertRaises(ValueError):policy.check_state(active|{"pool":"10.73.94.0/24"})
            base="[Interface]\nPrivateKey = x\nHeaderProtectionKey = y\n"
            self.assertIn("AllowedIPs = 10.73.93.2/32",policy.render(base,policy.active_peers(active,NOW)))
            with self.assertRaises(ValueError):policy.render(base,[dict(public_key=KEY,allowed_ips="0.0.0.0/0")])
            with self.assertRaises(ValueError):grants.LeasePolicy(t["node_id"],approval(t)|{"approved_pool":"10.73.91.0/24"})

    def test_dry_run_existing_signed_abi_and_wrong_key(self):
        t=target()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);node=root/t["node_id"];node.mkdir()
            private,public=keypair(root,"controller");_,wrong_pub=keypair(root,"wrong")
            command_path=root/"command.json"
            command_path.write_text(json.dumps(sign(command(t),private,root)))
            # Mock only root ownership reads for ordinary unprivileged CI;
            # actual openssl verification reads the fixture public key.
            with patch.object(grants.runtime,"validate",return_value=approval(t)),patch.object(grants,"protected_read",side_effect=lambda p,*args:p.read_bytes()),patch.object(grants.common,"protected_file",side_effect=lambda p,**kwargs:p.read_bytes()),patch.object(grants.common,"pinned_controller_key",return_value=public):
                policy,state,_=grants.plan(node,command_path,now=NOW)
                self.assertEqual(len(policy.active_peers(state,NOW)),1)
                self.assertFalse((node/"amneziawg/replacement-peer-grants.json").exists())
                # A correctly signed cross-pool command is still unauthorized.
                command_path.write_text(json.dumps(sign(command(t,clientIpv4="10.73.91.2"),private,root)))
                with self.assertRaises(ValueError):grants.plan(node,command_path,now=NOW)
                command_path.write_text(json.dumps(sign(command(t),private,root)))
                with patch.object(grants.common,"pinned_controller_key",return_value=wrong_pub),self.assertRaises(ValueError):grants.plan(node,command_path,now=NOW)
                command_path.write_text(json.dumps(sign(command(t),private,root)|{"revision":2}))
                with self.assertRaises(ValueError):grants.plan(node,command_path,now=NOW)

if __name__=="__main__":
    unittest.main()

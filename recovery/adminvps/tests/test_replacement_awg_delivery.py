import base64
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from test_enrollment_stage import target,trust,sshraw,spki,sha
from test_replacement_awg_grants import NOW,UID,UID2,KEY,KEY2,approval,command,stamp
import replacement_awg_delivery as delivery
from replacement_awg_grants import LeasePolicy
import awg_peer_grants as common

def record(t):
    raw=sshraw(b"d"*32)
    return dict(schema_version=1,node_id=t["node_id"],stage_hostname=t["stage_hostname"],
                delivery_ssh_public="ssh-ed25519 "+base64.b64encode(raw).decode(),
                delivery_ssh_sha256=sha(raw),synthetic_entitlement_id=UID,
                synthetic_peer_sha256=sha(base64.b64decode(KEY)),approved_for_synthetic_delivery=True,
                subscriber_publication_allowed=False)

def frame(req):
    return (json.dumps(req,separators=(",",":"))+"\n").encode()

class ReplacementDelivery(unittest.TestCase):
    def test_binding_and_restricted_ssh_uses_distinct_key(self):
        t=target();u=trust(t);r=record(t)
        key=delivery.binding(t,u,r)
        line=delivery.forced_line(t["node_id"],key).decode()
        self.assertIn('restrict,command="/usr/bin/python3 /opt/mnebyvpn-nodekit/replacement-runtime/replacement_awg_delivery.py --node-id '+t["node_id"]+' --mode serve"',line)
        for wrong in ({'subscriber_publication_allowed':True},{'approved_for_synthetic_delivery':False},{'delivery_ssh_public':u['enrollment_ssh_public'],'delivery_ssh_sha256':u['enrollment_ssh_sha256']},{'node_id':'fi-test-01'},{'synthetic_peer_sha256':'bad'}):
            with self.assertRaises(ValueError):delivery.binding(t,u,r|wrong)
        for repeated in (b"n"*32,b"c"*32):
            key=sshraw(repeated)
            with self.assertRaises(ValueError):delivery.binding(t,u,r|dict(delivery_ssh_public="ssh-ed25519 "+base64.b64encode(key).decode(),delivery_ssh_sha256=sha(key)))

    def test_frame_only_reserved_synthetic_peer(self):
        t=target();r=record(t);p=LeasePolicy(t["node_id"],approval(t))
        req=command(t,clientIpv4="10.73.93.253")
        self.assertEqual(delivery.checked_command(frame(req),Path(t["node_id"]),r,p,NOW),req)
        for change in ({'clientIpv4':'10.73.93.2'},{'entitlementId':UID2},{'peerPublicKey':KEY2},{'expiresAt':stamp(NOW+301)},{'nodeId':'fi-test-01'},{'clientIpv4':'10.73.91.253'}):
            with self.assertRaises(ValueError):delivery.checked_command(frame(req|change),Path(t["node_id"]),r,p,NOW)
        for raw in (frame(req)+frame(req),b'{"nodeId":1,"nodeId":2}\n',frame(req).strip(),b'x'*4097):
            with self.assertRaises(ValueError):delivery.checked_command(raw,Path(t["node_id"]),r,p,NOW)
        revoke=req|{"op":"revoke","revision":2,"expiresAt":None}
        self.assertEqual(delivery.checked_command(frame(revoke),Path(t["node_id"]),r,p,NOW),revoke)

    def test_handle_only_after_exact_runtime_and_signed_apply_receipt(self):
        t=target();u=trust(t);r=record(t);p=LeasePolicy(t["node_id"],approval(t))
        req=command(t,clientIpv4="10.73.93.253")
        with tempfile.TemporaryDirectory() as folder:
            node=Path(folder)/t["node_id"];node.mkdir()
            values={node/"replacement-target.json":t,node/"replacement-trust.json":u,node/"replacement-delivery.json":r}
            receipt={k:req[k] for k in ("nodeId","op","entitlementId","revision")}
            receipt["commandSha256"]=hashlib.sha256(common.signed_message(req)).hexdigest()
            def apply(actual,path,**kwargs):
                self.assertEqual(actual,node);self.assertEqual(path.read_bytes(),frame(req))
                self.assertEqual(path.stat().st_mode&0o777,0o600)
                return {"node_id":node.name,"applied":True,"published":False,"node_receipt":receipt}
            with patch.object(delivery.runtime,"read_json",side_effect=lambda p,*args:values[p]),patch.object(delivery,"verify_runtime",return_value=p),patch.object(delivery.service,"apply",side_effect=apply) as apply_mock:
                pre=delivery.handle(node,delivery.PREFLIGHT,run=Path(folder),now=NOW)
                self.assertTrue(pre["synthetic_channel"]);apply_mock.assert_not_called()
                self.assertTrue(delivery.handle(node,frame(req),run=Path(folder),now=NOW)["applied"])
                with self.assertRaises(ValueError):
                    delivery.handle(node,frame(req|{"clientIpv4":"10.73.93.3"}),run=Path(folder),now=NOW)
                self.assertEqual(apply_mock.call_count,1)
                with patch.object(delivery.service,"apply",return_value={"applied":True}),self.assertRaises(ValueError):
                    delivery.handle(node,frame(req),run=Path(folder),now=NOW)

if __name__=="__main__":unittest.main()

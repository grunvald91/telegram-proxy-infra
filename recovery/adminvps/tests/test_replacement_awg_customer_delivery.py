import base64,json,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sshraw,sha
from test_replacement_awg_delivery import record
from test_replacement_awg_grants import NOW,UID2,KEY2,approval as report,command
from test_replacement_awg_policy import RuntimePolicy
from replacement_awg_grants import LeasePolicy
import replacement_awg_customer_delivery as customer
import replacement_awg_policy as policy
import awg_peer_grants as common

def signature(body,key,root):
    (root/"msg").write_bytes(body)
    return base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(root/"msg")])).decode().rstrip("=")

class Tests(unittest.TestCase):
    def fixture(self,root,country="fi"):
        k=RuntimePolicy();node_pub=k.key(root/"node.pem");controller_pub=k.key(root/"controller.pem")
        t=target(country);u=trust(t,controller=controller_pub,node=node_pub);sm=record(t)
        a={"schemaVersion":1,"nodeId":t["node_id"],"endpointHost":t["stage_hostname"],
           "nodePublicSha256":sha(node_pub),"controllerPublicSha256":sha(controller_pub),
           "configSha256":"a"*64,"serverPublicKeySha256":"b"*64,"sourceBinarySha256":{n:"c"*64 for n in policy.BINARIES},
           "awgPool":t["awg_pool"],"egressInterface":"ens3","approvalRevision":1,"signature":"A"*86}
        a["signature"]=signature(policy.message(a),root/"controller.pem",root)
        blob=sshraw(b"p"*32)
        r={"schemaVersion":1,"nodeId":t["node_id"],"endpointHost":t["stage_hostname"],"endpointPort":51821,
           "awgPool":t["awg_pool"],"nodePublicSha256":sha(node_pub),"controllerPublicSha256":sha(controller_pub),
           "runtimeApprovalSha256":sha(policy.message(a)),"externalE2eProofSha256":"d"*64,
           "productionSshPublic":"ssh-ed25519 "+base64.b64encode(blob).decode(),"productionSshSha256":sha(blob),
           "releaseRevision":1,"maxLeaseSeconds":604800,"customerDeliveryApproved":True,"subscriberPublicationAllowed":False,
           "signature":"A"*86}
        r["signature"]=signature(customer.message(r),root/"controller.pem",root)
        review={"schema_version":1,"node_id":t["node_id"],"stage_hostname":t["stage_hostname"],
          "release_sha256":sha(customer.message(r)),"external_e2e_proof_sha256":"d"*64,
          "approved_for_customer_delivery":True,"subscriber_publication_allowed":False}
        return t,u,sm,review,r,a,node_pub,controller_pub
    def test_signature_and_distinct_release(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);t,u,sm,v,r,a,np,cp=self.fixture(root)
            self.assertTrue(customer.check_release(t,u,sm,v,r,a,np,cp))
            for change in ({"subscriberPublicationAllowed":True},{"productionSshPublic":sm["delivery_ssh_public"],
             "productionSshSha256":sm["delivery_ssh_sha256"]},{"externalE2eProofSha256":"e"*64},{"signature":"A"*86}):
                with self.assertRaises(ValueError):customer.check_release(t,u,sm,v,r|change,a,np,cp)
    def test_frame_only_non_synthetic_and_revoke_after_disable(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);t,u,sm,v,r,a,np,cp=self.fixture(root)
            node=root/t["node_id"];node.mkdir()
            lease=LeasePolicy(t["node_id"],report(t))
            cmd=command(t,entitlementId=UID2,peerPublicKey=KEY2,clientIpv4="10.73.93.7")
            values={node/"replacement-customer-release.json":r,node/"replacement-customer-review.json":v}
            def frame(c):
                return (json.dumps(dict(schemaVersion=1,releaseSha256=v["release_sha256"],releaseRevision=1,command=c,
                    frameSignature=signature(customer.frame_message(r,c),root/"controller.pem",root)),separators=(",",":"))+"\n").encode()
            def apply(actual,path,**kw):
                receipt={k:cmd[k] for k in ("nodeId","op","entitlementId","revision")}
                receipt["commandSha256"]=sha(common.signed_message(cmd))
                return {"node_id":node.name,"applied":True,"published":False,"active_peers":1,"node_receipt":receipt}
            with patch.object(customer.runtime,"read_json",side_effect=lambda p,*args:values[p]),patch.object(customer,"context",return_value=(lease,sm,cp,"key")),patch.object(customer.service,"apply",side_effect=apply):
                self.assertEqual(customer.handle(node,customer.PREFLIGHT,run=root)["release_sha256"],v["release_sha256"])
                self.assertTrue(customer.handle(node,frame(cmd),run=root,now=NOW)["applied"])
                for change in ({"clientIpv4":"10.73.93.253"},{"entitlementId":sm["synthetic_entitlement_id"]}):
                    with self.assertRaises(ValueError):customer.handle(node,frame(cmd|change),run=root,now=NOW)
                (node/"replacement-customer-disabled").touch()
                with self.assertRaises(ValueError):customer.handle(node,frame(cmd),run=root,now=NOW)
                cmd=cmd|{"op":"revoke","revision":2,"expiresAt":None}
                self.assertTrue(customer.handle(node,frame(cmd),run=root,now=NOW)["applied"])

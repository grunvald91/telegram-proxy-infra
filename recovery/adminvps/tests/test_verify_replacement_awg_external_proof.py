import base64,json,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sha
from test_replacement_awg_delivery import record
from test_replacement_awg_policy import RuntimePolicy
from test_replacement_awg_grants import KEY,KEY2,command,stamp,NOW
from replacement_awg_synthetic_profile import response_message
from replacement_awg_external_client import probe_message
from verify_replacement_awg_external_proof import verify,receipt_message
import replacement_awg_policy as policy
from awg_peer_grants import signed_message
class Proof(unittest.TestCase):
    def test_independent_signed_probe_and_exact_revoke(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);k=RuntimePolicy()
            def pair(role):
                pem=root/(role+".pem");raw=k.key(pem);p=root/(role+".der");p.write_bytes(raw);return pem,p,raw
            nk,node,np=pair("node");ck,ctl,cp=pair("controller");rk,runner,rp=pair("runner")
            def sign(key,payload):
                msg=root/"msg";msg.write_bytes(payload)
                return base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(msg)])).decode().rstrip("=")
            t=target();u=trust(t,controller=cp,node=np);d=record(t)
            a=k.sign({"schemaVersion":1,"nodeId":t["node_id"],"endpointHost":t["stage_hostname"],"nodePublicSha256":sha(np),"controllerPublicSha256":sha(cp),"configSha256":"a"*64,"serverPublicKeySha256":sha(base64.b64decode(KEY2)),"sourceBinarySha256":{n:"c"*64 for n in policy.BINARIES},"awgPool":t["awg_pool"],"egressInterface":"ens3","approvalRevision":1},ck,root)
            m={"schemaVersion":1,"nodeId":t["node_id"],"requestSha256":"d"*64,"entitlementId":d["synthetic_entitlement_id"],"peerSha256":d["synthetic_peer_sha256"],"clientIpv4":"10.73.93.253","hostname":t["stage_hostname"],"port":51821,"serverPublicKey":KEY2,"headerKey":KEY,"runtimeApprovalSha256":sha(policy.message(a))}
            m["signature"]=sign(nk,response_message(m))
            def evidence(op,issued,revision,nonce):
                c=command(t,op=op,clientIpv4=m["clientIpv4"],revision=revision,issuedAt=stamp(issued),expiresAt=stamp(issued+120) if op=="grant" else None,nonce=nonce)
                c["signature"]=sign(ck,signed_message(c))
                r={key:c[key] for key in ("nodeId","op","entitlementId","revision")}|{"commandSha256":sha(signed_message(c)),"appliedAt":stamp(issued+1),"nonce":"f"*64}
                r["signature"]=sign(nk,receipt_message(r));return {"command":c,"receipt":r}
            g=evidence("grant",NOW,1,"a"*64);r=evidence("revoke",NOW+30,2,"b"*64)
            p={"nodeId":t["node_id"],"runtimeApprovalSha256":m["runtimeApprovalSha256"],"profileSha256":sha(response_message(m)),"startedAt":stamp(NOW+5),"completedAt":stamp(NOW+25),"handshake":True,"encryptedBytes":True,"ping":True,"https":True,"egressIp":t["ssh_ipv4"],"customerPublication":False}
            p["signature"]=sign(rk,probe_message(p))
            with patch("verify_replacement_awg_external_proof.protected_read",side_effect=lambda p,*a:p.read_bytes()):
                out=verify(t,u,d,a,m,g,r,p,node,ctl,runner,sha(rp),now=NOW+31)
                self.assertTrue(out["signedIndependentProbe"]);self.assertFalse(out["poolUpdated"])
                with self.assertRaises(ValueError):verify(t,u,d,a,m,g,g,p,node,ctl,runner,sha(rp),now=NOW+31)
                with self.assertRaises(ValueError):verify(t,u,d,a,m,g,r,p|{"egressIp":"1.1.1.1"},node,ctl,runner,sha(rp),now=NOW+31)
                with self.assertRaises(ValueError):verify(t,u,d,a,m,g,r,p,node,ctl,ctl,sha(cp),now=NOW+31)
                with self.assertRaises(ValueError):verify(t,u,d,a,m,g,r,p,node,ctl,runner,sha(rp),now=NOW+2000)

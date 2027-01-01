import base64,hashlib,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sha
from test_replacement_awg_delivery import record
from test_replacement_awg_policy import RuntimePolicy
from test_replacement_awg_grants import KEY,KEY2
from replacement_awg_external_client import render
from replacement_awg_synthetic_profile import response_message
import replacement_awg_policy as policy
class ExternalClient(unittest.TestCase):
    def test_render_signed_material_and_only_two_routes(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);k=RuntimePolicy();np=k.key(root/"node.pem");cp=k.key(root/"controller.pem");node=root/"node.der";ctl=root/"controller.der";node.write_bytes(np);ctl.write_bytes(cp)
            t=target();u=trust(t,controller=cp,node=np);d=record(t)
            a=k.sign({"schemaVersion":1,"nodeId":t["node_id"],"endpointHost":t["stage_hostname"],"nodePublicSha256":sha(np),"controllerPublicSha256":sha(cp),"configSha256":"a"*64,"serverPublicKeySha256":sha(base64.b64decode(KEY2)),"sourceBinarySha256":{n:"c"*64 for n in policy.BINARIES},"awgPool":t["awg_pool"],"egressInterface":"ens3","approvalRevision":1},root/"controller.pem",root)
            m={"schemaVersion":1,"nodeId":t["node_id"],"requestSha256":"d"*64,"entitlementId":d["synthetic_entitlement_id"],"peerSha256":d["synthetic_peer_sha256"],"clientIpv4":"10.73.93.253","hostname":t["stage_hostname"],"port":51821,"serverPublicKey":KEY2,"headerKey":KEY,"runtimeApprovalSha256":sha(policy.message(a))}
            (root/"msg").write_bytes(response_message(m));m["signature"]=base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(root/"node.pem"),"-rawin","-in",str(root/"msg")])).decode().rstrip("=")
            with patch("replacement_awg_external_client.protected_read",side_effect=lambda p,*a:p.read_bytes()):
                config=render(t,u,d,a,node,ctl,m,KEY2,"1.1.1.1",derive=lambda _:KEY).decode()
                self.assertIn("AllowedIPs = 10.73.93.1/32, 1.1.1.1/32",config);self.assertIn("Endpoint = "+t["stage_hostname"]+":51821",config);self.assertNotIn("0.0.0.0/0",config)
                for bad in (m|{"hostname":"fi.mnebyvpn.site"},m|{"runtimeApprovalSha256":"e"*64},m|{"clientIpv4":"10.73.93.2"}):
                    with self.assertRaises(ValueError):render(t,u,d,a,node,ctl,bad,KEY2,"1.1.1.1",derive=lambda _:KEY)
                with self.assertRaises(ValueError):render(t,u,d,a,node,ctl,m,KEY2,"1.1.1.1",derive=lambda _:KEY2)

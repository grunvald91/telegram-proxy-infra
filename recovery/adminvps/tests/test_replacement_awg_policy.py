import base64
import hashlib
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[3]
sys.path[:0]=[str(ROOT/"nodekit"),str(ROOT/"recovery/adminvps")]
import replacement_awg_policy as policy

class RuntimePolicy(unittest.TestCase):
    def key(self,path):
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(path)],check=True,capture_output=True)
        return subprocess.check_output(["openssl","pkey","-in",str(path),"-pubout","-outform","DER"])
    def sign(self, approval, key, root):
        approval=approval|{"signature":"A"*86}
        (root/"message").write_bytes(policy.message(approval))
        signature=subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(root/"message")])
        return approval|{"signature":base64.urlsafe_b64encode(signature).decode().rstrip("=")}
    def test_actual_signature_and_tampering_both_regions(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d); nodepub=self.key(root/"node.pem"); controller=self.key(root/"controller.pem")
            sha=lambda data: hashlib.sha256(data).hexdigest()
            for country in ("fi","de"):
                node="rebuild-"+country+"-test01"
                approval=self.sign(dict(schemaVersion=1,nodeId=node,endpointHost=node+".mnebyvpn.site",nodePublicSha256=sha(nodepub),controllerPublicSha256=sha(controller),configSha256="a"*64,serverPublicKeySha256="b"*64,sourceBinarySha256={n:"c"*64 for n in policy.BINARIES},awgPool="10.73.94.0/24",egressInterface="ens3",approvalRevision=1),root/"controller.pem",root)
                policy.verify(approval,nodepub,controller)
                for fields in ({"nodeId":"fi-test-01"},{"endpointHost":"fi.mnebyvpn.site"},{"awgPool":"10.73.91.0/24"},{"awgPool":"10.73.95.0/24"},{"egressInterface":"eth0"},{"approvalRevision":2},{"configSha256":"d"*64},{"nodePublicSha256":sha(controller)},{"sourceBinarySha256":{n:"e"*64 for n in policy.BINARIES}}):
                    with self.subTest(fields=fields),self.assertRaises(ValueError):
                        policy.verify(approval|fields,nodepub,controller)
                with self.assertRaises(ValueError): policy.verify(approval,controller,nodepub)

    def test_exact_reviewed_material_and_pool(self):
        from test_enrollment_stage import target, trust
        from amneziawg_stage import make_config
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            nodepub=self.key(root/"node.pem"); controller=self.key(root/"controller.pem")
            t=target("de"); u=trust(t,controller=controller,node=nodepub)
            k=base64.b64encode(b"k"*32).decode()
            conf=make_config(k,k,address="10.73.93.1/24").encode()
            manifest=dict(node_id=t["node_id"],advertise_host=t["stage_hostname"],state="testing",activation_enabled=False,registration_enabled=False)
            awg=dict(node_id=t["node_id"],state="staged",activation_enabled=False,peers_enabled=False,subscribers_enabled=False,protocol="AmneziaWG 3.1",port=51821,test_address="10.73.93.1/24",config_sha256=hashlib.sha256(conf).hexdigest(),server_public_key=k,source_binary_sha256={n:"c"*64 for n in policy.BINARIES})
            args=(t,u,manifest,awg,conf,nodepub,controller)
            material=policy.material(*args,egress_interface="ens3")
            approval=self.sign(material|{"approvalRevision":1},root/"controller.pem",root)
            self.assertFalse(policy.admit(approval,*args,egress_interface="ens3")["customer_release"])
            for replacement in (awg|{"subscribers_enabled":True},awg|{"test_address":"10.73.94.1/24"},awg|{"port":51820}):
                with self.assertRaises(ValueError): policy.admit(approval,t,u,manifest,replacement,conf,nodepub,controller,egress_interface="ens3")
            with self.assertRaises(ValueError): policy.admit(approval,*args,egress_interface="eth0")

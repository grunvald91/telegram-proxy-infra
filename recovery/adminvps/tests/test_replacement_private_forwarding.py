import base64,datetime as dt,hashlib,json,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_replacement_awg_policy import RuntimePolicy
from test_enrollment_stage import sshraw
from replacement_private_forwarding import *
from replacement_private_forwarding_bundle import build,units
NOW=1800000000
def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
class Tests(unittest.TestCase):
    def test_dedicated_forwarding_review_and_exact_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);ctl=root/"controller.pem";pub=root/"controller.der";pub.write_bytes(RuntimePolicy().key(ctl))
            node="rebuild-fi-fixture";forward=sshraw(b'f'*32);host=sshraw(b'h'*32)
            for kind in ("dns-meter","telemt-admin"):
                hostname="controller.example.test" if kind=="dns-meter" else node+".mnebyvpn.site"
                socket="/run/mneby-replacement-dns/meter.sock" if kind=="dns-meter" else "/run/mneby-replacement-telemt/"+node+".sock"
                descriptor={"version":1,"nodeId":node,"controllerHost":hostname,"controllerSshHostKeySha256":sha(host),"socketPath":socket} if kind=="dns-meter" else {"nodeId":node,"nodeHostKeySha256":sha(host),"socketPath":socket}
                r={"schemaVersion":1,"kind":kind,"nodeId":node,"sshHost":hostname,"sshIpv4":"8.8.4.4","sshHostKeySha256":sha(host),"sshUser":dedicated_user(kind,node),
                   "forwardingSshPublic":"ssh-ed25519 "+base64.b64encode(forward).decode(),"forwardingSshSha256":sha(forward),"localSocketPath":socket,"remotePort":19098 if kind=="dns-meter" else 9096,
                   "descriptorSha256":"a"*64,"controllerPublicSha256":sha(pub.read_bytes()),"issuedAt":stamp(NOW),"expiresAt":stamp(NOW+3600),"approvedPrivateForwarding":True,"subscriberPublicationAllowed":False,"signature":"A"*86}
                r["descriptorSha256"]=descriptor_digest(r,descriptor);body=message(r);(root/"msg").write_bytes(body);r["signature"]=base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(ctl),"-rawin","-in",str(root/"msg")])).decode().rstrip("=")
                with patch("replacement_private_forwarding.protected_read",side_effect=lambda p,*a:p.read_bytes()):
                    self.assertEqual(verify_review(r,descriptor,pub,sha(body),NOW),r)
                    with self.assertRaises(ValueError):verify_review(r,descriptor,pub,sha(body),NOW+3601)
                config=server_plan(r);self.assertIn("AllowTcpForwarding local",config["sshd_config"]);self.assertIn("MaxSessions 0",config["sshd_config"]);self.assertIn("PermitListen none",config["sshd_config"])
                self.assertIn('permitopen="127.0.0.1:'+str(r["remotePort"])+'"',config["authorized_keys"])
                check_known(r,(hostname+" ssh-ed25519 "+base64.b64encode(host).decode()+"\n").encode())
                args=client_args(r,Path("/root/known"),Path("/root/key"));self.assertIn("-N",args);self.assertIn(socket+":127.0.0.1:"+str(r["remotePort"]),args);self.assertIn("StrictHostKeyChecking=yes",args)
                self.assertTrue(all("[Install]" not in u for u in units(r).values()))
                with self.assertRaises(ValueError):message(r|{"remotePort":22})
                with self.assertRaises(ValueError):message(r|{"sshIpv4":"188.120.254.223"})
    def test_source_bundle_import(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)/"bundle";m=build(root)
            for p,h in m["files"].items():self.assertEqual(sha((root/p).read_bytes()),h)
            self.assertFalse(m["started"])
            subprocess.run(["/usr/bin/python3","-c","import replacement_private_forwarding_run"],cwd=root/"runtime",check=True,capture_output=True)

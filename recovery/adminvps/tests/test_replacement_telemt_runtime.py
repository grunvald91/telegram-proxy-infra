import base64,hashlib,json,os,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sha
from test_replacement_awg_policy import RuntimePolicy
from replacement_telemt_runtime import release_message,transport_digest,verify_release,seed_config,validate_persistent_config,unit_source
from replacement_telemt_run import prepare
from replacement_telemt_bundle import build
class PrivateTelemt(unittest.TestCase):
    def fixture(self,root):
        k=RuntimePolicy();np=k.key(root/"node.pem");cp=k.key(root/"controller.pem");pub=root/"controller.der";pub.write_bytes(cp)
        t=target('de');u=trust(t,controller=cp,node=np)
        desc={"nodeId":t["node_id"],"nodeHostKeySha256":base64.b64decode(t["host_key_fingerprint"].split(":")[1]+"=").hex(),"socketPath":"/run/mneby-replacement-telemt/"+t["node_id"]+".sock"}
        r={"schemaVersion":1,"nodeId":t["node_id"],"stageHostname":t["stage_hostname"],"tlsDomain":"example.org","controllerPublicSha256":sha(cp),"transportSha256":transport_digest(t,desc),"reviewRevision":1,"privateOnly":True,"publicActivation":False,"signature":"A"*86}
        msg=root/"msg";msg.write_bytes(release_message(r))
        sig=subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(root/"controller.pem"),"-rawin","-in",str(msg)])
        r["signature"]=base64.urlsafe_b64encode(sig).decode().rstrip("=")
        return t,u,pub,desc,r
    def test_signed_release_and_persistent_state_not_reset(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);t,u,pub,desc,r=self.fixture(root)
            with patch("replacement_telemt_runtime.protected_read",side_effect=lambda p,*a:p.read_bytes()):
                self.assertEqual(verify_release(t,u,r,desc,pub,sha(release_message(r))),r)
                with self.assertRaises(ValueError):verify_release(t,u,r|{"publicActivation":True},desc,pub,sha(release_message(r)))
                with self.assertRaises(ValueError):verify_release(t,u,r,desc|{"nodeHostKeySha256":"a"*64},pub,sha(release_message(r)))
            cred=root/"cred";state=root/"state";cred.mkdir(mode=0o700);state.mkdir(mode=0o700)
            seed=seed_config(r,"a"*64);(cred/"seed.toml").write_bytes(seed);(cred/"release.json").write_text(json.dumps(r))
            p=prepare(cred,state)
            custom=seed.replace(b"[access.user_enabled]",b'dns_0123456789abcdef01234567 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"\n[access.user_enabled]').replace(b"smoke_disabled = false",b"smoke_disabled = false\ndns_0123456789abcdef01234567 = true")
            p.write_bytes(custom);self.assertEqual(prepare(cred,state).read_bytes(),custom)
            with self.assertRaises(ValueError):validate_persistent_config(custom.replace(b"127.0.0.1:9096",b"0.0.0.0:9096"),"example.org","a"*64)
    def test_bundle_import_and_inactive_unit(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)/"bundle";t=target('de');m=build(t,root)
            for p,h in m["files"].items():self.assertEqual(hashlib.sha256((root/p).read_bytes()).hexdigest(),h)
            subprocess.run(["/usr/bin/python3","-c","import replacement_telemt_runtime,verify,run"],cwd=root/"runtime",capture_output=True,check=True)
            u=unit_source(t["node_id"]);self.assertNotIn("[Install]",u);self.assertIn("DynamicUser=yes",u);self.assertIn("StateDirectory=",u);self.assertFalse(m["publicActivation"])

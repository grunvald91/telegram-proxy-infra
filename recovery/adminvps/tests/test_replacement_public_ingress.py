import base64,datetime as dt,json,os,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sha
from test_replacement_awg_policy import RuntimePolicy
from test_replacement_dns_catalog import synthetic
from replacement_public_ingress import *
NOW=1800000000
def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
class Ingress(unittest.TestCase):
    def test_signed_canary_and_production_requires_all_proofs(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);k=RuntimePolicy();np=k.key(root/"node.pem");cp=k.key(root/"ctl.pem");pub=root/"ctl.der";pub.write_bytes(cp)
            t=target("de");u=trust(t,controller=cp,node=np);catalog=synthetic()
            r={"schemaVersion":1,"nodeId":t["node_id"],"endpointHost":t["stage_hostname"],"publicIpv4":t["ssh_ipv4"],"mode":"canary","runnerIpv4":"1.1.1.1","issuedAt":stamp(NOW),"expiresAt":stamp(NOW+600),
                "nodePublicSha256":sha(np),"controllerPublicSha256":sha(cp),"dnsReleaseSha256":"a"*64,"xrayReleaseSha256":"b"*64,"telemtReleaseSha256":"c"*64,"catalogSha256":sha(shared.canonical_json(catalog)),
                "websocketCertificateSha256":"d"*64,"externalProofs":{},"subscriberPublicationAllowed":False,"signature":"A"*86}
            body=message(r);(root/"msg").write_bytes(body);r["signature"]=base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(root/"ctl.pem"),"-rawin","-in",str(root/"msg")])).decode().rstrip("=")
            with patch("replacement_public_ingress.protected_read",side_effect=lambda p,*a:p.read_bytes()):
                self.assertEqual(verify_release(t,u,r,pub,sha(body),NOW),r)
                with self.assertRaises(ValueError):verify_release(t,u,r,pub,sha(body),NOW+601)
            files=render(t,r,catalog)
            front=files["front.conf"].decode();sni=files["sni.conf"].decode()
            for port,upstream in ((853,18854),(2053,2054),(9446,9447)):
                self.assertIn("listen "+t["ssh_ipv4"]+":"+str(port)+";",front);self.assertIn("proxy_pass 127.0.0.1:"+str(upstream),front)
            self.assertIn("listen "+t["ssh_ipv4"]+":8443 ssl;",front);self.assertIn("proxy_pass http://127.0.0.1:18946;",front)
            self.assertEqual(front.count("allow 1.1.1.1;"),4);self.assertIn("allow 1.1.1.1;",sni);self.assertIn('default "";',sni);self.assertIn("limit_conn",sni)
            units=unit_sources(t,r);self.assertEqual(len(units),3);self.assertTrue(any("IPAddressDeny=0.0.0.0/8" in x for x in units.values()));self.assertTrue(any("--watch" in x for x in units.values()))
            with self.assertRaises(ValueError):message(r|{"mode":"production","runnerIpv4":None,"subscriberPublicationAllowed":True})
            prod=r|{"mode":"production","runnerIpv4":None,"externalProofs":{x:"e"*64 for x in PROOFS},"subscriberPublicationAllowed":True}
            self.assertNotIn("allow 1.1.1.1;",render(t,prod,catalog)["sni.conf"].decode())
            with self.assertRaises(ValueError):message(r|{"runnerIpv4":"127.0.0.1"})

    def test_source_bundle_import(self):
        from replacement_public_ingress_bundle import build
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)/"bundle";m=build(target(),root)
            for name,h in m["files"].items():self.assertEqual(sha((root/name).read_bytes()),h)
            self.assertFalse(m["started"])
            runtime=root/"runtime";env=os.environ|{"PYTHONPATH":str(runtime/"nodekit")+":"+str(runtime/"recovery/adminvps"),"PYTHONDONTWRITEBYTECODE":"1"}
            subprocess.run(["/usr/bin/python3","-c","import replacement_public_ingress_check"],cwd=folder,env=env,check=True,capture_output=True)

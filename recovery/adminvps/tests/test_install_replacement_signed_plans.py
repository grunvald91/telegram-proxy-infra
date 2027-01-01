import base64,datetime as dt,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sshraw,sha
from test_replacement_dns_catalog import synthetic
from replacement_public_ingress import shared,render,unit_sources
from replacement_public_ingress_bundle import emit as emit_ingress
from replacement_private_forwarding import dedicated_user,descriptor_digest,server_plan
from replacement_private_forwarding_bundle import emit as emit_forward,units
from install_replacement_bundle import verified_plan,digest
NOW=1800000000
def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
class Plans(unittest.TestCase):
    def test_regenerated_ingress_plan_and_wrong_target_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);t=target();u=trust(t);catalog=synthetic()
            r={"schemaVersion":1,"nodeId":t["node_id"],"endpointHost":t["stage_hostname"],"publicIpv4":t["ssh_ipv4"],"mode":"canary","runnerIpv4":"1.1.1.1","issuedAt":stamp(NOW),"expiresAt":stamp(NOW+600),
                "nodePublicSha256":u["node_public_sha256"],"controllerPublicSha256":u["controller_public_sha256"],"dnsReleaseSha256":"a"*64,"xrayReleaseSha256":"b"*64,"telemtReleaseSha256":"c"*64,
                "catalogSha256":sha(shared.canonical_json(catalog)),"websocketCertificateSha256":"d"*64,"externalProofs":{},"subscriberPublicationAllowed":False,"signature":"A"*86}
            files=render(t,r,catalog)|{"units/"+k:v.encode() for k,v in unit_sources(t,r).items()}
            out=root/"plan";emit_ingress(out,files,t)
            with patch("replacement_public_ingress.verify_release",return_value=r):
                ops=verified_plan(t,"ingress-plan",out,digest((out/"manifest.json").read_bytes()),expected_review="a"*64,review=r,controller=root/"ctl.der",trust=u,catalog=catalog,owner_uid=__import__("os").geteuid())
                self.assertTrue(any(str(k).endswith("public-ingress/front.conf") for k in ops));self.assertTrue(any(str(k).endswith("sni.conf") for k in ops))
                with self.assertRaises(ValueError):verified_plan(target("de"),"ingress-plan",out,digest((out/"manifest.json").read_bytes()),expected_review="a"*64,review=r,controller=root/"ctl.der",trust=u,catalog=catalog,owner_uid=__import__("os").geteuid())
    def test_forwarding_server_stages_only_reviewed_config_no_sshd_write(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);t=target();node=t["node_id"];hostsha=base64.b64decode(t["host_key_fingerprint"].split(":")[1]+"=").hex();key=sshraw(b'd'*32)
            desc={"nodeId":node,"nodeHostKeySha256":hostsha,"socketPath":"/run/mneby-replacement-telemt/"+node+".sock"}
            r={"schemaVersion":1,"kind":"telemt-admin","nodeId":node,"sshHost":t["stage_hostname"],"sshIpv4":t["ssh_ipv4"],"sshHostKeySha256":hostsha,"sshUser":dedicated_user("telemt-admin",node),
                "forwardingSshPublic":"ssh-ed25519 "+base64.b64encode(key).decode(),"forwardingSshSha256":sha(key),"localSocketPath":desc["socketPath"],"remotePort":9096,"descriptorSha256":"a"*64,
                "controllerPublicSha256":"b"*64,"issuedAt":stamp(NOW),"expiresAt":stamp(NOW+600),"approvedPrivateForwarding":True,"subscriberPublicationAllowed":False,"signature":"A"*86}
            r["descriptorSha256"]=descriptor_digest(r,desc);srv=server_plan(r)
            files={"server/authorized_keys":srv["authorized_keys"].encode(),"server/sshd_config":srv["sshd_config"].encode()}|{"units/"+k:v.encode() for k,v in units(r).items()}
            out=root/"plan";emit_forward(out,files)
            with patch("replacement_private_forwarding.verify_review",return_value=r):
                ops=verified_plan(t,"forwarding-server-plan",out,digest((out/"manifest.json").read_bytes()),expected_review="a"*64,review=r,controller=root/"ctl.der",descriptor=desc,owner_uid=__import__("os").geteuid())
                self.assertTrue(all("/forwarding-plans/" in str(p) for p in ops));self.assertFalse(any(str(p).startswith("/etc/ssh/") for p in ops))

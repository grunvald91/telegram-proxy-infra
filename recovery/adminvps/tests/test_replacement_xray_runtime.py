import base64,datetime as dt,json,os,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sha
from test_replacement_awg_policy import RuntimePolicy
from replacement_xray_runtime import *
NOW=1800000000
def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
def sig(root,key,body):
    p=root/"msg";p.write_bytes(body)
    return base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(p)])).decode().rstrip("=")
class ReplacementXray(unittest.TestCase):
    def fixture(self,root,country):
        k=RuntimePolicy();np=k.key(root/"node.pem");cp=k.key(root/"controller.pem");pub=root/"controller.der";pub.write_bytes(cp)
        target_data=target(country);tr=trust(target_data,controller=cp,node=np)
        node=target_data["node_id"]
        private=base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
        def runner(args,*,input):return subprocess.run(args,input=input,capture_output=True,check=True)
        pubkey=derive_reality_public(private,Path("/usr/bin/openssl"),runner)
        manifest={"node_id":node,"advertise_host":target_data["stage_hostname"],"state":"staged","vpn_users_enabled":False,"activation_enabled":False,
         "controller_enrolled":False,"independent_e2e_verified":False,"vpn_port":2053,"reality_sni":"www.cloudflare.com","xray_sha256":"a"*64,
         "reality_public_key":pubkey,"reality_short_id":"b"*16}
        raw=compact({"log":{"loglevel":"warning"},"inbounds":[{"tag":"nodekit-"+node+"-reality","listen":"0.0.0.0","port":2053,"protocol":"vless",
          "settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{
          "show":False,"target":"www.cloudflare.com:443","xver":0,"serverNames":["www.cloudflare.com"],"privateKey":private,"shortIds":["b"*16]}}}],
          "outbounds":[{"tag":"direct","protocol":"freedom"}]})
        mat=material_digest(target_data,manifest,raw)
        release={"schemaVersion":1,"nodeId":node,"countryCode":country.upper(),"stageHostname":target_data["stage_hostname"],"nodePublicSha256":sha(np),
          "controllerPublicSha256":sha(cp),"materialSha256":mat,"reviewRevision":1,"privateOnly":True,"publicActivation":False,"signature":"A"*86}
        release["signature"]=sig(root,root/"controller.pem",release_message(release));pin=sha(release_message(release))
        snap={"schemaVersion":1,"nodeId":node,"countryCode":country.upper(),"privateReleaseSha256":pin,"revision":1,"issuedAt":stamp(NOW),"validUntil":stamp(NOW+90),"grants":[
            {"entitlementId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","billingRevision":1,"credential":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","expiresAt":stamp(NOW+30)}],"signature":"A"*86}
        snap["signature"]=sig(root,root/"controller.pem",snapshot_message(snap))
        return target_data,tr,pub,manifest,raw,mat,release,pin,snap
    def test_signed_membership_and_exact_private_config(self):
        for country in ("fi","de"):
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder);t,u,pub,m,raw,mat,rel,pin,snap=self.fixture(root,country)
                with patch("replacement_xray_runtime.protected_read",side_effect=lambda p,*a:p.read_bytes()):
                    self.assertEqual(verify_release(t,u,rel,pub,pin,mat),rel)
                    self.assertEqual(verified_snapshot(t,u,pin,pub,compact(snap),NOW),snap)
                    with self.assertRaises(ValueError):verified_snapshot(t,u,pin,pub,compact(snap),NOW+91)
                    with self.assertRaises(ValueError):verified_snapshot(t,u,"f"*64,pub,compact(snap),NOW)
                    with self.assertRaises(subprocess.SubprocessError):verified_snapshot(t,u,pin,pub,compact(snap|{"revision":2}),NOW)
                    fence=root/"highwater.json";observe(fence,snap);observe(fence,snap)
                    with self.assertRaises(ValueError):observe(fence,snap|{"grants":[]})
                    observe(fence,snap|{"revision":2})
                    with self.assertRaises(ValueError):observe(fence,snap)
                c=config(t,m,raw,snap,NOW)
                self.assertEqual([x["listen"] for x in c["inbounds"]],["127.0.0.1"]*2)
                self.assertEqual([x["port"] for x in c["inbounds"]],[WS_PORT,REALITY_PORT]);self.assertEqual(c["inbounds"][0]["streamSettings"]["wsSettings"]["path"],WS_PATH)
                self.assertEqual(c["inbounds"][0]["settings"]["clients"][0]["id"],snap["grants"][0]["credential"])
                self.assertEqual(c["inbounds"][1]["settings"]["clients"][0]["flow"],"xtls-rprx-vision")
                self.assertEqual(config(t,m,raw,snap,NOW+31)["inbounds"][0]["settings"]["clients"],[])

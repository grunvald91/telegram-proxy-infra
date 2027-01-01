import asyncio,base64,datetime as dt,json,tempfile,subprocess,unittest,os
from unittest.mock import patch
from pathlib import Path
from test_enrollment_stage import target,trust,sha
from test_replacement_awg_policy import RuntimePolicy
import replacement_dns_snapshot as dns
from fi_dns_signed_grants import message
from fi_dns_highwater import Highwater

def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
def signature(body,key,root):
    (root/"msg").write_bytes(body)
    return base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(root/"msg")])).decode().rstrip("=")
NOW=1800000000
class Tests(unittest.TestCase):
    def setUp(self):
        # Fixture is non-root; mock file ownership check only, still execute
        # actual OpenSSL signature verification and durable highwater fence.
        for module in ("fi_dns_signed_grants.protected_file","replacement_dns_snapshot.protected_file"):
            p=patch(module,side_effect=lambda path,**kw:path.read_bytes());p.start();self.addCleanup(p.stop)
    def setup(self,root,country):
        k=RuntimePolicy();np=k.key(root/"node.pem");cp=k.key(root/"controller.pem")
        pub=root/"controller.der";pub.write_bytes(cp);pub.chmod(0o600)
        t=target(country);u=trust(t,controller=cp,node=np)
        code=country.upper();host="abc123def456."+dns.ZONES[code]
        snapshot={"schemaVersion":1,"nodeId":t["node_id"],"countryCode":code,"revision":1,
            "issuedAt":stamp(NOW),"validUntil":stamp(NOW+90),"grants":[{"entitlementId":"cccccccc-cccc-4ccc-8ccc-cccccccccccc",
              "credentialRevision":1,"tokenSha256":dns.hostname_digest(code,host),"expiresAt":stamp(NOW+1000),"state":"ACTIVE_TRIAL"}],
            "signature":"A"*86}
        snapshot["signature"]=signature(message(snapshot),root/"controller.pem",root)
        release={"schemaVersion":1,"nodeId":t["node_id"],"countryCode":code,"zone":dns.ZONES[code],
            "nodePublicSha256":sha(np),"controllerPublicSha256":sha(cp),"catalogSha256":"a"*64,
            "certificateSha256":"b"*64,"meterTransportSha256":"c"*64,"reviewRevision":1,
            "privateRuntimeApproved":True,"publicActivation":False,"signature":"A"*86}
        release["signature"]=signature(dns.release_message(release),root/"controller.pem",root)
        return t,u,pub,host,snapshot,release
    def test_signed_replacement_both_countries_and_legacy_digests(self):
        for country in ("fi","de"):
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder);t,u,pub,host,snapshot,release=self.setup(root,country)
                self.assertEqual(dns.verified_snapshot(t,u,json.dumps(snapshot).encode(),pub,NOW),snapshot)
                self.assertEqual(dns.meter_policy(t,snapshot,host,NOW),"TRIAL")
                self.assertIsNone(dns.meter_policy(t,snapshot,host,NOW+91))
                with self.assertRaises(ValueError):dns.verified_snapshot(t,u,json.dumps(snapshot|{"countryCode":"XX"}).encode(),pub,NOW)
                digest=sha(dns.release_message(release))
                self.assertEqual(dns.verify_release(t,u,release,pub,digest),release)
                for patch in ({"publicActivation":True},{"catalogSha256":"f"*64},{"meterTransportSha256":"f"*64}):
                    with self.assertRaises((ValueError,subprocess.SubprocessError)):dns.verify_release(t,u,release|patch,pub,digest)
    def test_snapshot_highwater_and_gate_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);t,u,pub,host,snapshot,release=self.setup(root,"fi")
            p=root/"release.json";p.write_text(json.dumps(release));p.chmod(0o600)
            gate=dns.PrivateDnsGate(t,u,p,pub,sha(dns.release_message(release)),clock=lambda:NOW)
            self.assertTrue(gate.bound("a"*64,"b"*64,"c"*64));self.assertFalse(gate.bound("b"*64,"b"*64,"c"*64))
            a=dns.ReplacementDnsAuthorizer(t,u,pub,root/"snapshot.json",Highwater(root/"highwater.json",owner_uid=os.getuid()),gate,clock=lambda:NOW,reader=lambda path,**kw:path.read_bytes())
            with patch.object(dns,"atomic_snapshot",side_effect=lambda path,raw:path.write_bytes(raw)):
                self.assertEqual(a.accept(json.dumps(snapshot).encode()),1)
            self.assertTrue(asyncio.run(a.allowed(host)))
            self.assertFalse(asyncio.run(a.allowed("abc123def456.dns.mnebyvpn.site")))
            (root/"private-dns-disabled").touch()
            self.assertFalse(asyncio.run(a.allowed(host)))

    def test_existing_per_question_meter_uses_exact_new_country_digest_and_trial_mode(self):
        import sys;sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"nodekit/tests"))
        from test_fi_dns_metered_dot import Auth,Meter,Resolver,question,answer
        from fi_dns_metered_dot import charge_one_question
        for code in ("FI","DE"):
            host="abc123def456."+dns.ZONES[code]
            auth=Auth();meter=Meter();resolver=Resolver()
            async def mode(_):return "TRIAL"
            q=question()
            r=asyncio.run(charge_one_question(host,q,authorizer=auth,meter=meter,resolver=resolver,
                chargeable=lambda _:False,meter_policy=mode,hostname_digest_fn=lambda h:dns.hostname_digest(code,h)))
            self.assertEqual(r,answer(q))
            self.assertEqual(meter.calls[0][1],dns.hostname_digest(code,host))
            self.assertEqual(len(meter.settled),1)

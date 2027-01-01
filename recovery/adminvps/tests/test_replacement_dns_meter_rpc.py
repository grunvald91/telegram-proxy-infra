import asyncio,base64,hashlib,json,subprocess,tempfile,unittest,uuid
from pathlib import Path
from replacement_dns_meter_rpc import ReplacementSignedQueryMeter,request_bytes,decision_bytes,validate_decision,timestamp,MeterRpcError,canonical,UnixMeterTransport
NOW=1800000000
class MeterTests(unittest.TestCase):
    def test_both_regions_bound_to_node_release_and_signed_reply(self):
        for country in ('FI','DE'):
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder)
                for role in ('node','controller'):
                    subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(root/(role+'.pem'))],check=True,capture_output=True)
                    subprocess.run(['openssl','pkey','-in',str(root/(role+'.pem')),'-pubout','-out',str(root/(role+'.pub'))],check=True,capture_output=True)
                def sign(role,body):
                    p=root/(role+'.msg');p.write_bytes(body)
                    return subprocess.check_output(['openssl','pkeyutl','-sign','-inkey',str(root/(role+'.pem')),'-rawin','-in',str(p)])
                def verify(role,body,proof):
                    p=root/(role+'.verify');p.write_bytes(body);s=root/(role+'.sig');s.write_bytes(proof)
                    subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(root/(role+'.pub')),'-rawin','-in',str(p),'-sigfile',str(s)],check=True,capture_output=True)
                seen=[]
                async def transport(raw):
                    wire=json.loads(raw);sig=base64.urlsafe_b64decode(wire.pop('signature')+'==')
                    verify('node',request_bytes(wire),sig);seen.append(wire)
                    d={'version':1,'requestSha256':hashlib.sha256(request_bytes(wire)).hexdigest(),'result':{'reserve':'RESERVED','settle':'SETTLED','release':'RELEASED'}[wire['op']],'decidedAt':timestamp(NOW)}
                    d['signature']=base64.urlsafe_b64encode(sign('controller',decision_bytes(d))).decode().rstrip('=')
                    return json.dumps(d).encode()
                node='rebuild-'+country.lower()+'-fixture'
                meter=ReplacementSignedQueryMeter(transport,lambda b:sign('node',b),lambda b,s:verify('controller',b,s),node_id=node,country=country,release_sha='a'*64,transport_sha='b'*64,clock=lambda:NOW)
                async def exercise():
                    rid=uuid.uuid4();self.assertTrue(await meter.reserve('c'*64,rid));self.assertTrue(await meter.settle(rid));await meter.release(rid)
                asyncio.run(exercise())
                self.assertEqual([x['nodeId'] for x in seen],[node]*3)
                self.assertEqual([x['releaseSha256'] for x in seen],['a'*64]*3)
                self.assertEqual(len({x['nonce'] for x in seen}),3)
                self.assertEqual(request_bytes(seen[0]),canonical(['MNEBYVPN_REPLACEMENT_DNS_METER_REQUEST_V1',1,node,country,'a'*64,'reserve',seen[0]['requestId'],'c'*64,timestamp(NOW),seen[0]['nonce']]))
                with self.assertRaises(MeterRpcError):
                    ReplacementSignedQueryMeter(transport,lambda b:sign('node',b),lambda b,s:None,node_id=node,country='XX',release_sha='a'*64,transport_sha='b'*64)
    def test_transport_review_bound_to_exact_path_and_peer(self):
        desc={'version':1,'nodeId':'rebuild-fi-fixture','controllerHost':'controller.example.test','controllerSshHostKeySha256':'a'*64,'socketPath':'/run/mneby-replacement-dns/meter.sock'}
        digest=hashlib.sha256(canonical(['MNEBYVPN_REPLACEMENT_DNS_METER_TRANSPORT_V1',1,desc['nodeId'],desc['controllerHost'],desc['controllerSshHostKeySha256'],desc['socketPath']])).hexdigest()
        self.assertEqual(UnixMeterTransport(Path(desc['socketPath']),desc,digest).transport_sha256,digest)
        with self.assertRaises(MeterRpcError):UnixMeterTransport(Path(desc['socketPath']),desc|{'controllerHost':'other.example.test'},digest)

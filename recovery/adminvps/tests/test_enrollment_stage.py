import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "recovery/adminvps"), str(ROOT / "nodekit")]
import enrollment_stage as stage
import fi_enrollment_ssh as signer


def b64(v):
    return base64.urlsafe_b64encode(v).rstrip(b"=").decode()


def spki(raw):
    return signer.SPKI_HEADER + raw


def sshraw(raw):
    return struct.pack(">I",11)+b"ssh-ed25519"+struct.pack(">I",32)+raw


def sha(v):
    return hashlib.sha256(v).hexdigest()


def target(country="fi"):
    node="rebuild-"+country+"-abc123"
    return dict(schema_version=1,country=country,node_id=node,ssh_ipv4="8.8.4.4",stage_hostname=node+".mnebyvpn.site",host_key_fingerprint="SHA256:"+"a"*43,awg_pool="10.73.93.0/24",approved_for_staging=True,subscriber_publication_allowed=False)


def trust(t, *, controller=spki(b"c"*32), node=spki(b"n"*32), ssh=sshraw(b"s"*32)):
    return dict(schema_version=1, node_id=t["node_id"], stage_hostname=t["stage_hostname"], node_public_sha256=sha(node), controller_public_spki=base64.b64encode(controller).decode(), controller_public_sha256=sha(controller), enrollment_ssh_public="ssh-ed25519 "+base64.b64encode(ssh).decode(), enrollment_ssh_sha256=sha(ssh), approved_for_enrollment_stage=True, subscriber_publication_allowed=False)


def keypair(dir,name):
    priv=dir/(name+".pk8");pub=dir/(name+".spki")
    subprocess.run(["openssl","genpkey","-algorithm","ED25519","-outform","DER","-out",str(priv)],check=True,capture_output=True)
    subprocess.run(["openssl","pkey","-inform","DER","-in",str(priv),"-pubout","-outform","DER","-out",str(pub)],check=True,capture_output=True)
    return priv,pub


class ReplacementEnrollment(unittest.TestCase):
    def test_trust_pins_and_forced_line(self):
        for country in ("fi","de"):
            t=target(country);u=trust(t)
            raw,key=stage.validate_trust(t,u)
            line=stage.forced_line(u,key).decode()
            self.assertEqual(raw,spki(b"c"*32))
            self.assertIn('restrict,command="/usr/bin/python3 /opt/mnebyvpn-nodekit/replacement-enrollment.py ',line)
            self.assertIn('--node-id '+t['node_id']+' --replacement-host '+t['stage_hostname'],line)
            self.assertEqual(line.count('\n'),1)
            for change in ({"node_id":"fi-test-01"},{"stage_hostname":"fi.mnebyvpn.site"},{"approved_for_enrollment_stage":False},{"subscriber_publication_allowed":True},{"controller_public_sha256":"a"*64},{"enrollment_ssh_sha256":"a"*64},{"enrollment_ssh_public":u["enrollment_ssh_public"]+" unrestricted"},{"secret":"not accepted"}):
                with self.subTest(change=change),self.assertRaises(ValueError):stage.validate_trust(t,{**u,**change})
            with self.assertRaises(ValueError):stage.validate_trust(t,trust(t,ssh=sshraw(b'c'*32)))
            with self.assertRaises(ValueError):stage.validate_trust(t,trust(t,node=spki(b'c'*32)))

    def test_sign_replacement_actual_ed25519_proof(self):
        t=target("de")
        with tempfile.TemporaryDirectory() as tmp:
            n=Path(tmp)/t['node_id'];i=n/'identity';i.mkdir(parents=True)
            priv,pub=keypair(i,'node');priv.rename(i/'node-private.pk8');pub.rename(i/'node-public.spki')
            cp,cu=keypair(n,'ctl');cu.rename(n/'controller-access.spki')
            node_pub=(i/'node-public.spki').read_bytes();ctl_pub=(n/'controller-access.spki').read_bytes()
            manifest=dict(node_id=t['node_id'],advertise_host=t['stage_hostname'],state='testing',registration_enabled=False,activation_enabled=False)
            (n/'manifest.json').write_text(json.dumps(manifest))
            now=dt.datetime(2027,1,1,10,0,tzinfo=dt.timezone.utc)
            challenge=dict(nodeId=t['node_id'],endpointHost=t['stage_hostname'],publicSpki=b64(node_pub),challengeId='11111111-2222-4333-8444-555555555555',nonce=b64(bytes(range(32))),expiresAt='2027-01-01T10:04:00.000Z')
            challenge['controllerSignature']=b64(signer.openssl_sign(cp,signer.canonical_message(challenge)))
            args=dict(node_id=t['node_id'],replacement_host=t['stage_hostname'])
            with patch.object(signer,'private_dir'),patch.object(signer,'private_file',side_effect=lambda p,max_bytes=4096:p.read_bytes()):
                proof=signer.sign_challenge(challenge,n,sha(node_pub),sha(ctl_pub),now,**args)
                signer.openssl_verify(i/'node-public.spki',signer.b64(proof['signature'],signer.B64_86,64),signer.proof_message(proof))
                self.assertEqual(proof['nodeId'],t['node_id'])
                for kwargs in ({},{'node_id':t['node_id']},{'node_id':t['node_id'],'replacement_host':'de.mnebyvpn.site'},{'node_id':'rebuild-fi-abc123','replacement_host':'rebuild-fi-abc123.mnebyvpn.site'}):
                    with self.assertRaises(signer.EnrollmentSshError):signer.sign_challenge(challenge,n,sha(node_pub),sha(ctl_pub),now,**kwargs)
                for changed in ({'nonce':b64(b'x'*32)},{'endpointHost':'fi.mnebyvpn.site'},{'nodeId':'fi-test-01'},{'expiresAt':'2027-01-01T10:06:00.000Z'}):
                    with self.assertRaises(signer.EnrollmentSshError):signer.sign_challenge({**challenge,**changed},n,sha(node_pub),sha(ctl_pub),now,**args)
                (n/'manifest.json').write_text(json.dumps({**manifest,'activation_enabled':True}))
                with self.assertRaises(signer.EnrollmentSshError):signer.sign_challenge(challenge,n,sha(node_pub),sha(ctl_pub),now,**args)

    def test_no_authorized_key_before_trust_and_handler_verified(self):
        t=target();u=trust(t)
        n=Path('/tmp')/t['node_id'];handler=Path('/tmp/handler.py');app=Path('/tmp/app');ssh=Path('/tmp/ssh')
        manifest=dict(node_id=t['node_id'],advertise_host=t['stage_hostname'],state='testing',registration_enabled=False,activation_enabled=False)
        data={n/'manifest.json':json.dumps(manifest).encode(),n/'identity/node-public.spki':spki(b'n'*32),handler:b'reviewed github handler'}
        writes=[]
        with patch.object(stage,'protected_dir'),patch.object(stage,'protected_read',side_effect=lambda p,max_bytes=4096:data[p]),patch.object(stage,'write_once',side_effect=lambda *args,**kwargs:writes.append(args[0])),patch.object(stage,'authorized_key',side_effect=lambda *args,**kwargs:writes.append('authorized_key')):
            with self.assertRaises(ValueError):stage.stage(t,u,n,app,ssh,handler,'f'*64,install=True)
            self.assertEqual(writes,[])
            result=stage.stage(t,u,n,app,ssh,handler,sha(data[handler]),install=True)
            self.assertEqual(writes,[app/'replacement-enrollment.py',n/'controller-access.spki',n/'replacement-target.json',n/'replacement-trust.json','authorized_key'])
            self.assertFalse(result['db_enrollment_started'])
            self.assertFalse(result['subscriber_publication'])

if __name__=='__main__': unittest.main()

import base64,hashlib,json,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_enrollment_stage import target,trust,sshraw,sha
from replacement_private_snapshot_delivery import binding,handle,receipt_message
from replacement_private_snapshot_bundle import build
class SnapshotDelivery(unittest.TestCase):
    def test_dedicated_channel_and_exact_receipt(self):
        t=target();u=trust(t);raw=sshraw(b'd'*32)
        review={"schemaVersion":1,"nodeId":t["node_id"],"stageHostname":t["stage_hostname"],"sshPublic":"ssh-ed25519 "+base64.b64encode(raw).decode(),"sshSha256":sha(raw),"allowedKinds":["dns","xray"],"approvedForPrivateSnapshotDelivery":True,"subscriberPublicationAllowed":False}
        self.assertEqual(binding(t,u,review),review["sshPublic"].split()[1])
        with self.assertRaises(ValueError):binding(t,u,review|{"sshPublic":u["enrollment_ssh_public"],"sshSha256":u["enrollment_ssh_sha256"]})
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);node=root/t["node_id"];node.mkdir();work=node/"dns-candidate";work.mkdir()
            values={node/"replacement-target.json":t,node/"replacement-trust.json":u,node/"replacement-snapshot-delivery.json":review,work/"private-release.json":{}}
            frame={"schemaVersion":1,"nodeId":node.name,"kind":"dns","privateReleaseSha256":"a"*64,"snapshot":{"revision":2}}
            with patch("replacement_private_snapshot_delivery.read",side_effect=lambda p,*a:values[p]),patch("replacement_private_snapshot_delivery.protected_dir"),patch("replacement_private_snapshot_delivery.protected_read",return_value=b'a'*64),patch("replacement_private_snapshot_delivery.dns.verify_release"),patch("replacement_private_snapshot_delivery.dns.verified_snapshot",return_value={"revision":2}),patch("replacement_private_snapshot_delivery.Highwater"),patch("replacement_private_snapshot_delivery.dns.atomic_snapshot") as persist,patch("replacement_private_snapshot_delivery.dns_message",return_value=b"transcript"),patch("replacement_private_snapshot_delivery.private_file"),patch("replacement_private_snapshot_delivery.openssl_sign",return_value=b'b'*64) as signer:
                r=handle(node,json.dumps(frame).encode()+b"\n",now=1800000000)
                self.assertEqual(r["snapshotSha256"],sha(b"transcript"));self.assertEqual(r["revision"],2)
                persist.assert_called_once();self.assertEqual(signer.call_args.args[1],receipt_message(r))
                with self.assertRaises(ValueError):handle(node,json.dumps(frame|{"privateReleaseSha256":"b"*64}).encode()+b"\n",now=1800000000)
    def test_source_bundle_import(self):
        with tempfile.TemporaryDirectory() as folder:
            output=Path(folder)/"bundle";m=build(target(),output)
            for p,h in m["files"].items():self.assertEqual(hashlib.sha256((output/p).read_bytes()).hexdigest(),h)
            self.assertFalse(m["publicActivation"])
            subprocess.run(["/usr/bin/python3","-c","import replacement_private_snapshot_delivery"],cwd=output,check=True,capture_output=True)

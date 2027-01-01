import base64
import contextlib
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock,patch

from test_enrollment_stage import keypair,target,trust
import test_replacement_awg_policy
from amneziawg_stage import make_config
import replacement_awg_activation as activation
import verify_material_export

class ReplacementActivate(unittest.TestCase):
    def real_fixture(self,folder):
        root=Path(folder);t=target("de");node=root/t["node_id"];identity=node/"identity";identity.mkdir(parents=True)
        (node/"amneziawg").mkdir()
        priv,pub=keypair(identity,"node");priv.rename(identity/"node-private.pk8");pub.rename(identity/"node-public.spki")
        node_pub=(identity/"node-public.spki").read_bytes()
        signer=test_replacement_awg_policy.RuntimePolicy()
        controller=signer.key(root/"controller.pem");u=trust(t,controller=controller,node=node_pub)
        (node/"controller-access.spki").write_bytes(controller)
        key=base64.b64encode(b"k"*32).decode()
        conf=make_config(key,key,address="10.73.93.1/24").encode()
        (node/"amneziawg/awg0.conf").write_bytes(conf)
        manifest=dict(node_id=node.name,advertise_host=t["stage_hostname"],state="testing",
                      roles=["vpn","dns","sni-proxy","tunnel"],activation_enabled=False,registration_enabled=False)
        awg=dict(node_id=node.name,state="staged",activation_enabled=False,peers_enabled=False,subscribers_enabled=False,
                 protocol="AmneziaWG 3.1",port=51821,test_address="10.73.93.1/24",
                 config_sha256=hashlib.sha256(conf).hexdigest(),server_public_key=key,
                 source_binary_sha256={n:"c"*64 for n in activation.policy.BINARIES})
        for name,value in (("replacement-target.json",t),("replacement-trust.json",u),("manifest.json",manifest),("amneziawg/manifest.json",awg)):
            (node/name).write_bytes(activation.encoded(value))
        material=activation.policy.material(t,u,manifest,awg,conf,node_pub,controller,egress_interface="ens3")
        approval=signer.sign(material|{"approvalRevision":1},root/"controller.pem",root)
        source=root/"approval.json";source.write_bytes(activation.encoded(approval))
        return root,node,source,material,approval,key

    def test_real_node_attestation_and_signed_preflight(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,source,material,approval,key=self.real_fixture(folder)
            def runner(args,**kw):
                if str(args[0]).endswith("/awg"):
                    self.assertEqual(args[-1],"pubkey")
                    return subprocess.CompletedProcess(args,0,key+"\n","")
                self.assertIn("openssl",str(args[0]))
                return subprocess.run(args,**kw)
            with patch.object(activation.runtime,"protected_dir"),patch.object(activation.runtime,"protected_read",side_effect=lambda p,*a:p.read_bytes()),patch.object(activation,"protected_read",side_effect=lambda p,*a:p.read_bytes()),patch.object(activation.runtime,"observe_network",return_value="ens3"),patch.object(activation.runtime,"verify_binaries"),patch.object(activation,"assert_idle"),patch.object(activation.units,"install_units"):
                exported=activation.export_material(node,run=root,runner=runner)
                self.assertEqual(exported["material"],material)
                self.assertEqual(exported["materialSha256"],activation.policy.material_digest(material))
                t=activation.runtime.read_json(node/"replacement-target.json")
                u=activation.runtime.read_json(node/"replacement-trust.json")
                node_pub=(node/"identity/node-public.spki").read_bytes()
                self.assertEqual(verify_material_export.verify(t,u,exported,node_pub),exported["materialSha256"])
                with self.assertRaises(ValueError):
                    verify_material_export.verify(t,u,exported|{"materialSha256":"a"*64},node_pub)
                (root/"msg").write_bytes(activation.policy.attestation_message(material))
                (root/"sig").write_bytes(base64.urlsafe_b64decode(exported["nodeSignature"]+"=="))
                subprocess.run(["openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",str(node/"identity/node-public.spki"),
                                "-rawin","-in",str(root/"msg"),"-sigfile",str(root/"sig")],check=True,capture_output=True)
                args,accepted,computed=activation.preflight(node,source,run=root,runner=runner)
                self.assertEqual(accepted,approval)
                self.assertEqual(computed,material)
                source.write_bytes(activation.encoded(approval|{"egressInterface":"wrong"}))
                with self.assertRaises(ValueError):activation.preflight(node,source,run=root,runner=runner)
                source.write_bytes(activation.encoded(approval|{"approvalRevision":2}))
                with self.assertRaises(ValueError):activation.preflight(node,source,run=root,runner=runner)
                self.assertEqual(activation.runtime.read_json(node/"manifest.json")["state"],"testing")
                self.assertFalse(activation.approval_file(node).exists())

    def test_transaction_order_and_rollback_on_partial_start(self):
        node=Path("/tmp")/target()["node_id"];source=Path("/tmp/approval");back=node/"backup"
        events=[]
        result={"published":False,"peerless":True}
        failure_at=[None]
        def runner(args,**kw):
            events.append(tuple(args))
            if tuple(args)==failure_at[0]:raise subprocess.CalledProcessError(1,args)
            return subprocess.CompletedProcess(args,0,"","")
        with patch.object(activation,"lock",return_value=contextlib.nullcontext()),patch.object(activation,"preflight",return_value=((),{},{})),patch.object(activation,"backup",side_effect=lambda *a:events.append("backup") or back),patch.object(activation,"configure",side_effect=lambda *a,**kw:events.append("configure")),patch.object(activation,"verify_live",side_effect=lambda *a,**kw:events.append(("verify",kw["persistent"])) or result),patch.object(activation,"rollback",side_effect=lambda *a,**kw:events.append("rollback")):
            self.assertEqual(activation.activate(node,source,runner=runner),result)
            services=activation.units.units(node.name)
            self.assertEqual(events,["backup","configure"]+[("systemctl","start",u) for u in services]+[("verify",False)]+[("systemctl","enable",u) for u in services]+[("verify",True)])
            events.clear();failure_at[0]=("systemctl","start",services[1])
            with self.assertRaises(subprocess.CalledProcessError):activation.activate(node,source,runner=runner)
            self.assertEqual(events[-1],"rollback")
            self.assertFalse(any(isinstance(e,tuple) and len(e)>1 and e[1]=="enable" for e in events))
            events.clear()
            with patch.object(activation,"preflight",side_effect=ValueError("bad approval")),self.assertRaises(ValueError):
                activation.activate(node,source,runner=runner)
            self.assertFalse(events)

    def test_configure_and_verified_rollback_preserve_exact_original(self):
        with tempfile.TemporaryDirectory() as folder:
            root,node,source,material,approval,key=self.real_fixture(folder)
            before={p:(node/p).read_bytes() for p in activation.FILES}
            def runner(args,**kw):
                if str(args[0]).endswith("/awg"):return subprocess.CompletedProcess(args,0,key+"\n","")
                if args[0]=="systemctl":return subprocess.CompletedProcess(args,0,"","")
                self.assertIn("openssl",str(args[0]));return subprocess.run(args,**kw)
            def write(path,data,*,install):
                if path.exists():self.assertEqual(path.read_bytes(),data)
                else:path.write_bytes(data)
            with patch.object(activation.runtime,"protected_dir"),patch.object(activation.runtime,"protected_read",side_effect=lambda p,*a:p.read_bytes()),patch.object(activation,"protected_read",side_effect=lambda p,*a:p.read_bytes()),patch.object(activation.runtime,"observe_network",return_value="ens3"),patch.object(activation.runtime,"verify_binaries"),patch.object(activation,"protected_dir",side_effect=lambda path,**kw:path.mkdir(exist_ok=True)),patch.object(activation,"write_once",side_effect=write),patch.object(activation,"assert_idle"),patch.object(activation.egress,"down") as egress_down,patch.object(activation.units,"down"):
                args,_,_=activation.runtime.context(node,staged=True,runner=runner)
                back=activation.backup(node)
                activation.configure(node,args,approval,material,runner=runner)
                self.assertEqual(activation.runtime.validate(node,runner=runner)["mode"],"production")
                # A network rollback failure must not restore dormant manifests.
                egress_down.side_effect=ValueError("NAT still open")
                with self.assertRaises(ValueError):activation.rollback(node,back,run=root,runner=runner)
                self.assertEqual(activation.runtime.read_json(node/"manifest.json")["state"],"active")
                egress_down.side_effect=None
                activation.rollback(node,back,run=root,runner=runner)
                self.assertFalse(activation.approval_file(node).exists())
                self.assertEqual({p:(node/p).read_bytes() for p in activation.FILES},before)

    def test_live_proof_rejects_peer_or_address_drift(self):
        node=Path("/tmp")/target()["node_id"]
        address=["10.73.93.1"];peers=[""]
        def runner(args,**kw):
            if args[:2]==["systemctl","is-active"] or args[:2]==["systemctl","is-enabled"]:out=""
            elif args[-1]=="listen-port":out="51821\n"
            elif args[-1]=="allowed-ips":out=peers[0]
            elif args[:4]==["ip","-j","-4","addr"]:out=json.dumps([{"addr_info":[{"local":address[0],"prefixlen":24}]}])
            else:self.fail(str(args))
            return subprocess.CompletedProcess(args,0,out,"")
        with patch.object(activation.runtime,"validate",return_value={"approved_pool":"10.73.93.0/24","approved_egress":"ens3"}),patch.object(activation.units,"interface_present",return_value=True),patch.object(activation.guard,"verify"),patch.object(activation.egress,"verify_active"):
            self.assertTrue(activation.verify_live(node,persistent=True,runner=runner)["peerless"])
            peers[0]="other-peer\t10.73.93.2/32\n"
            with self.assertRaises(ValueError):activation.verify_live(node,persistent=True,runner=runner)
            peers[0]="";address[0]="10.73.91.1"
            with self.assertRaises(ValueError):activation.verify_live(node,persistent=True,runner=runner)

if __name__=="__main__":
    unittest.main()

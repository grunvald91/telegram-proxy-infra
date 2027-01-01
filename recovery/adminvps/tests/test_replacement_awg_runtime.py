import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_enrollment_stage import target, trust, stage
import test_replacement_awg_policy
from amneziawg_stage import make_config
import replacement_awg_runtime as runtime

class RuntimeGuard(unittest.TestCase):
    def test_network_excludes_wrong_and_old_host(self):
        t=target()
        addr=[{"ifname":"ens3","addr_info":[{"local":t["ssh_ipv4"]}]}]
        route=[{"dst":"default","dev":"ens3"}]
        def check(a,r):
            def command(args,**kw):
                return subprocess.CompletedProcess(args,0,json.dumps(a if "addr" in args else r),"")
            return runtime.observe_network(t,runner=command)
        self.assertEqual(check(addr,route),"ens3")
        for a,r in [(addr,[]),(addr,route+route),(addr,[{"dst":"default","dev":"awg0"}]),
                    (addr,[{"dst":"default","dev":"eth0"}]),([],route),
                    (addr+[{"ifname":"eth1","addr_info":[{"local":"217.11.167.91"}]}],route)]:
            with self.subTest(a=a,r=r),self.assertRaises(ValueError): check(a,r)

    def test_runtime_signature_config_and_active_state(self):
        import base64
        sign=test_replacement_awg_policy.RuntimePolicy()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);nodepub=sign.key(root/"node.pem");controller=sign.key(root/"controller.pem")
            for region in ("fi","de"):
                t=target(region);u=trust(t,controller=controller,node=nodepub);node=root/t["node_id"]
                key=base64.b64encode(b"k"*32).decode()
                conf=make_config(key,key,address="10.73.93.1/24").encode()
                m=dict(node_id=node.name,advertise_host=t["stage_hostname"],state="active",activation_enabled=True,registration_enabled=True,roles=["vpn","dns","sni-proxy","tunnel"])
                a=dict(node_id=node.name,state="active",activation_enabled=True,peers_enabled=True,subscribers_enabled=False,protocol="AmneziaWG 3.1",port=51821,test_address="10.73.93.1/24",config_sha256=hashlib.sha256(conf).hexdigest(),server_public_key=key,source_binary_sha256={n:"c"*64 for n in runtime.policy.BINARIES})
                mat=runtime.policy.material(t,u,m,a,conf,nodepub,controller,egress_interface="ens3")
                approval=sign.sign(mat|{"approvalRevision":1},root/"controller.pem",root)
                records={node/"replacement-target.json":t,node/"replacement-trust.json":u,node/"manifest.json":m,node/"amneziawg/manifest.json":a,node/"amneziawg/replacement-approval.json":approval}
                files={node/"amneziawg/awg0.conf":conf,node/"identity/node-public.spki":nodepub,node/"controller-access.spki":controller}
                def runner(args,**kwargs):
                    self.assertEqual(args[-1],"pubkey")
                    self.assertEqual(kwargs["input"],key+"\n")
                    return subprocess.CompletedProcess(args,0,key+"\n","")
                with patch.object(runtime,"protected_dir"),patch.object(runtime,"read_json",side_effect=lambda p,*args:records[p]),patch.object(runtime,"protected_read",side_effect=lambda p,*args:files[p]),patch.object(runtime,"observe_network",return_value="ens3"),patch.object(runtime,"verify_binaries"):
                    result=runtime.validate(node,runner=runner)
                    self.assertEqual(result["approved_pool"],t["awg_pool"])
                    self.assertFalse(result["customer_release"])
                    for path,changed in [(node/"manifest.json",m|{"state":"testing"}),(node/"amneziawg/manifest.json",a|{"subscribers_enabled":True}),(node/"amneziawg/replacement-approval.json",approval|{"egressInterface":"eth0"}),(node/"replacement-target.json",t|{"node_id":"fi-test-01"})]:
                        old=records[path];records[path]=changed
                        with self.subTest(path=path),self.assertRaises(ValueError): runtime.validate(node,runner=runner)
                        records[path]=old
                    for bad in (conf+b"PostUp = true\n",conf+b"Address = 10.73.94.1/24\n",conf+b"[Peer]\n"):
                        files[node/"amneziawg/awg0.conf"]=bad
                        with self.assertRaises(ValueError): runtime.validate(node,runner=runner)
                    files[node/"amneziawg/awg0.conf"]=conf
                    with patch.object(runtime,"observe_network",return_value="eth0"),self.assertRaises(ValueError):runtime.validate(node,runner=runner)
                    with self.assertRaises(ValueError):runtime.validate(node,runner=lambda *args,**kw:subprocess.CompletedProcess(args,0,"wrong",""))

    def test_runtime_stage_hash_check_before_writes(self):
        bundle=Path("/tmp/reviewed");app=Path("/tmp/app")
        files={bundle/f:f.encode() for f in stage.RUNTIME_FILES}
        manifest={f:hashlib.sha256(files[bundle/f]).hexdigest() for f in stage.RUNTIME_FILES}
        files[bundle/"runtime-manifest.json"]=json.dumps(manifest).encode()
        with patch.object(stage,"protected_read",side_effect=lambda p,*args:files[p]),patch.object(stage,"protected_dir"),patch.object(stage,"write_once") as write:
            stage.install_runtime(bundle,app,install=True)
            self.assertEqual(write.call_count,len(stage.RUNTIME_FILES))
            for call in write.call_args_list:self.assertEqual(call.args[0].parent,app/"replacement-runtime")
            write.reset_mock()
            files[bundle/"replacement_awg_runtime.py"]=b"drift"
            with self.assertRaises(ValueError):stage.install_runtime(bundle,app,install=True)
            write.assert_not_called()

if __name__=="__main__": unittest.main()

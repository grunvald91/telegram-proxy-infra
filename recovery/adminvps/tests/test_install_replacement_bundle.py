import json,os,stat,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from test_enrollment_stage import target
from test_replacement_dns_catalog import synthetic,review
from replacement_dns_catalog import render
from replacement_dns_bundle import build as build_dns
from replacement_telemt_bundle import build as build_telemt
from replacement_xray_bundle import build as build_xray
from replacement_private_snapshot_bundle import build as build_snapshot
from replacement_public_ingress_bundle import build as build_ingress
from replacement_private_forwarding_bundle import build as build_forward
from install_replacement_bundle import *
UID=os.geteuid()
class Installer(unittest.TestCase):
    def test_every_source_bundle_exact_inventory_and_install_check(self):
        builders={"dns-runtime":build_dns,"telemt-runtime":build_telemt,"xray-runtime":build_xray,"snapshot-runtime":build_snapshot,"ingress-runtime":build_ingress}
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder);t=target()
            for kind,builder in builders.items():
                bundle=base/kind;builder(t,bundle)
                dest=base/(kind+"-root");dest.mkdir(mode=0o700)
                pin=digest((bundle/"manifest.json").read_bytes());data=verify_bundle(kind,t,bundle,pin,owner_uid=UID)
                ops=operations(kind,t,data);self.assertGreater(len(ops),2)
                result=apply(dest,ops,owner_uid=UID,install=True)
                self.assertEqual(result["createdFiles"],len(ops));self.assertFalse(result["started"])
                self.assertEqual(apply(dest,ops,owner_uid=UID,install=True)["createdFiles"],0)
                self.assertTrue(apply(dest,ops,owner_uid=UID,install=False)["checked"])
                p=next(iter(ops));actual=actual_path(dest,p);self.assertEqual(actual.read_bytes(),ops[p][0])
                original=actual.read_bytes();actual.write_bytes(b"tampered")
                with self.assertRaises(ValueError):apply(dest,ops,owner_uid=UID,install=True)
                self.assertEqual(actual.read_bytes(),b"tampered");actual.write_bytes(original)
            bundle=base/"forward";build_forward(bundle)
            data=verify_bundle("forwarding-runtime",t,bundle,digest((bundle/"manifest.json").read_bytes()),owner_uid=UID)
            self.assertTrue(all(str(p).startswith("/opt/mnebyvpn-nodekit/replacement-private-forwarding/") for p in operations("forwarding-runtime",t,data)))
            candidate=base/"dns-candidate";candidate.mkdir(mode=0o700);c=synthetic();files,_=render(t,review(t,c),c)
            for name,raw in files.items():p=candidate/name;p.write_bytes(raw);p.chmod(0o600)
            data=verify_bundle("dns-candidate",t,candidate,digest((candidate/"manifest.json").read_bytes()),owner_uid=UID)
            self.assertTrue(all(mode==0o600 for raw,mode in operations("dns-candidate",t,data).values()))
    def test_tampering_extra_symlink_and_atomic_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);t=target();bundle=root/"bundle";build_snapshot(t,bundle);pin=digest((bundle/"manifest.json").read_bytes())
            extra=bundle/"evil";extra.write_text("bad");extra.chmod(0o600)
            with self.assertRaises(ValueError):verify_bundle("snapshot-runtime",t,bundle,pin,owner_uid=UID)
            extra.unlink();extra.symlink_to(bundle/"manifest.json")
            with self.assertRaises(ValueError):verify_bundle("snapshot-runtime",t,bundle,pin,owner_uid=UID)
            extra.unlink();data=verify_bundle("snapshot-runtime",t,bundle,pin,owner_uid=UID);ops=operations("snapshot-runtime",t,data)
            dest=root/"dest";dest.mkdir(mode=0o700)
            first=next(iter(ops));apply(dest,{first:ops[first]},owner_uid=UID,install=True)
            def fail(_):raise OSError("fixture failure")
            with self.assertRaises(OSError):apply(dest,ops,owner_uid=UID,install=True,after_write=fail)
            self.assertEqual(actual_path(dest,first).read_bytes(),ops[first][0]);self.assertTrue(all(not actual_path(dest,p).exists() for p in ops if p!=first))
    def test_colocation_conflicts_and_controller_identity(self):
        t=target();node=t["node_id"]
        row="tcp LISTEN 0 128 127.0.0.1:18854 0.0.0.0:* users:((python,pid=12,fd=4))"
        def runner(*args,**kw):return SimpleNamespace(stdout=row)
        report=colocation_preflight(t,runner=runner,cgroup=lambda _:f"/system.slice/mneby-replacement-dns-{node}.service",meminfo=lambda:"MemTotal: 1048576 kB",disk=lambda _:SimpleNamespace(free=5*1024**3))
        self.assertEqual(report["checkedListeners"],1);self.assertFalse(report["productionLoadTested"])
        with self.assertRaises(ValueError):colocation_preflight(t,runner=runner,cgroup=lambda _:"/system.slice/unrelated.service",meminfo=lambda:"MemTotal: 1048576 kB",disk=lambda _:SimpleNamespace(free=5*1024**3))
        ctl={"schema_version":1,"role":"controller","country":"ru","node_id":"rebuild-ru-fixture","ssh_ipv4":"8.8.4.4","stage_hostname":"rebuild-ru-fixture.mnebyvpn.site","host_key_fingerprint":t["host_key_fingerprint"],"approved_for_staging":True,"subscriber_publication_allowed":False}
        self.assertEqual(validate_install_target(ctl),ctl)
        with self.assertRaises(ValueError):validate_install_target(ctl|{"ssh_ipv4":"188.120.254.223"})
        row="tcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:((postgres,pid=19,fd=4))"
        with self.assertRaises(ValueError):colocation_preflight(ctl,runner=runner,cgroup=lambda _:"",meminfo=lambda:"MemTotal: 2097152 kB",disk=lambda _:SimpleNamespace(free=5*1024**3))

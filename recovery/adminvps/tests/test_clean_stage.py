import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
import subprocess
import os

SRC=Path(__file__).parents[1]/"clean_stage.py"
spec=importlib.util.spec_from_file_location("clean_stage", SRC)
c=importlib.util.module_from_spec(spec); spec.loader.exec_module(c)

class CleanStageContract(unittest.TestCase):
    def target(self, **kwargs):
        return dict(schema_version=1,country="fi",node_id="rebuild-fi-test01",ssh_ipv4="8.8.4.4",stage_hostname="rebuild-fi-test01.mnebyvpn.site",host_key_fingerprint="SHA256:"+"a"*43,awg_pool="10.73.93.0/24",approved_for_staging=True,subscriber_publication_allowed=False)|kwargs

    def test_reject_old_nonglobal_and_live_host(self):
        for ip in (*c.PROTECTED,"127.0.0.1","10.0.0.1","192.0.2.1"):
            with self.subTest(ip=ip),self.assertRaises(ValueError): c.validate_target(self.target(ssh_ipv4=ip))
        for values in ({"stage_hostname":"fi.mnebyvpn.site"},{"country":"de"},{"subscriber_publication_allowed":True},{"approved_for_staging":False},{"host_key_fingerprint":"accept-new"},{"node_id":"fi-test-01"},{"password":"oops"}):
            with self.subTest(values=values),self.assertRaises(ValueError): c.validate_target(self.target(**values))

    def test_pool_and_inventory(self):
        for pool in ("10.73.91.0/24", "10.73.93.1/24", "10.73.93.0/25", "10.74.93.0/24", None):
            with self.subTest(pool=pool), self.assertRaises(ValueError):
                c.validate_target(self.target(awg_pool=pool))
        with tempfile.TemporaryDirectory() as d:
            directory=Path(d)
            a=directory/"rebuild-fi-test01.json"
            b=directory/"rebuild-de-test02.json"
            a.write_text(json.dumps(self.target()))
            c.validate_inventory(directory,a)
            other=self.target(country="de",node_id="rebuild-de-test02",stage_hostname="rebuild-de-test02.mnebyvpn.site",ssh_ipv4="1.1.1.1",host_key_fingerprint="SHA256:"+"b"*43)
            b.write_text(json.dumps(other))
            with self.assertRaisesRegex(ValueError,"awg_pool"):
                c.validate_inventory(directory,a)
            b.write_text(json.dumps(other | {"awg_pool":"10.73.94.0/24"}))
            c.validate_inventory(directory,a)

    def test_duplicate_json_refused(self):
        with self.assertRaises(ValueError): json.loads('{"a": 1, "a":2}',object_pairs_hook=c.no_duplicates)

    def test_all_three_services_and_order(self):
        calls=c.steps(self.target(), Path('/run/bundle'), Path('/run/bundle/spec.json'),{k:'a'*64 for k in c.AWG_NAMES})
        names=[Path(x[1]).name for x in calls]
        self.assertEqual(names,["provision_node.py","amneziawg_artifacts.py","amneziawg_stage.py","awg_lifecycle.py","install_awg_watchdog.py","dns_proxy_stage.py","telemt_stage.py","telemt_stage.py","awg_lifecycle.py"])
        self.assertEqual(set(c.spec(self.target())["services"]),{"dns","vpn","sni-proxy","tunnel"})
        self.assertTrue(all('activate' not in command and 'canary' not in command for command in calls))
        self.assertIn('fi_awg_production_policy.py',c.STAGE_FILES)

    def test_hash_manifest_complete_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            manifest={}
            for name in c.STAGE_FILES+c.AWG_NAMES:
                (p/name).write_text(name);manifest[name]=c.sha(p/name)
            self.assertEqual(set(c.validate_bundle(p,manifest)),set(c.AWG_NAMES))
            with self.assertRaises(ValueError): c.validate_bundle(p,dict(manifest,extra='a'*64))
            (p/'telemt_stage.py').write_text('other')
            with self.assertRaises(ValueError): c.validate_bundle(p,manifest)

    def test_execute_refuses_wrong_target_and_stops_after_failure(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); manifest={}
            p.chmod(0o700)
            for name in c.STAGE_FILES+c.AWG_NAMES:
                (p/name).write_text(name);manifest[name]=c.sha(p/name)
            addr=lambda ip: Mock(stdout=json.dumps([{"addr_info":[{"local":ip}]}]))
            with patch.object(c,"STATE_ROOT",p/"no-existing-node"), patch.object(c,"validate_private_bundle"):
                wrong=Mock(return_value=addr("1.1.1.1"))
                with self.assertRaises(ValueError): c.execute(self.target(),p,manifest,runner=wrong)
                self.assertEqual(wrong.call_count,1)
                good=Mock(side_effect=[addr("8.8.4.4"),Mock(stdout=""),subprocess.CalledProcessError(2,"provision")])
                with self.assertRaises(subprocess.CalledProcessError): c.execute(self.target(),p,manifest,runner=good)
                self.assertEqual(good.call_count,3)
                self.assertEqual(Path(good.call_args.args[0][1]).name,"provision_node.py")
                self.assertEqual((p/"private-spec.json").stat().st_mode&0o777,0o600)

    def test_workflow_is_manual_and_source_only(self):
        text=(SRC.parents[2]/'.github/workflows/adminvps-clean-replacement.yml').read_text()
        self.assertIn("github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'",text)
        self.assertIn('StrictHostKeyChecking=yes',text)
        self.assertNotIn('accept-new',text)
        self.assertIn('persist-credentials: false',text)
        self.assertIn('LIVE_CUSTOMER_PUBLICATION=false',text)
        self.assertNotIn('repository_dispatch:',text)
        self.assertIn("if: inputs.phase == 'enrollment'", text)
        self.assertIn("REPLACEMENT_ENROLLMENT_TRUST_ONLY=true", text)
        self.assertIn("if: inputs.phase == 'stage'", text)
        self.assertIn("options: [stage, enrollment, material, activation, delivery, dns-candidate, xray-candidate, snapshot-candidate, ingress-candidate, telemt-candidate, telemt-smoke, telemt-api-canary, customer-delivery-stage]",text)
        self.assertIn("inputs.phase == 'activation' && secrets.RECOVERY_AWG_RUNTIME_APPROVAL",text)
        candidate=text.split("\n  telemt-candidate:",1)[1]
        self.assertNotIn("secrets.",candidate);self.assertNotIn("ssh ",candidate)
        self.assertIn("replacement_telemt_bundle.py",candidate)
        self.assertIn("replacement_xray_bundle.py",candidate)
        self.assertIn("replacement_private_snapshot_bundle.py",candidate)
        self.assertIn("replacement_public_ingress_bundle.py",candidate)
        self.assertLess(text.index("--mode plan --approval"),text.index("--mode activate --approval"))
        self.assertIn("modes=(check)",text)
        self.assertIn("verify_material_export.py",text)
        self.assertIn("path: ${{ runner.temp }}/replacement-public/",text)

if __name__=='__main__': unittest.main()

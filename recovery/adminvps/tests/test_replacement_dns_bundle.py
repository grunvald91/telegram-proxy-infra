import hashlib,os,subprocess,tempfile,unittest
from pathlib import Path
from test_enrollment_stage import target
from replacement_dns_bundle import build,unit_sources
class BundleTests(unittest.TestCase):
    def test_inactive_bundle_and_import_actual_runtime(self):
        for country in ('fi','de'):
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder)/'bundle';t=target(country);m=build(t,root)
                self.assertFalse(m['publicActivation'])
                self.assertEqual(m['nodeId'],t['node_id'])
                for p,h in m['files'].items():self.assertEqual(hashlib.sha256((root/p).read_bytes()).hexdigest(),h)
                env=os.environ|{'PYTHONPATH':str(root/'runtime/nodekit')+':'+str(root/'runtime/recovery/adminvps'),'PYTHONDONTWRITEBYTECODE':'1'}
                subprocess.run(['/usr/bin/python3','-c','import replacement_dns_entrypoint'],cwd=folder,env=env,capture_output=True,check=True)
                units=unit_sources(t)
                self.assertEqual(len(units),2)
                for unit in units.values():
                    self.assertIn('--check',unit)
                    self.assertIn('ProtectSystem=strict',unit)
                    self.assertNotIn('[Install]',unit)
                    self.assertNotIn('0.0.0.0',unit)
                with self.assertRaises(ValueError):build(t,root)

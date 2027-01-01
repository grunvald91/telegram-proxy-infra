"""Offline regression for the released FI worker source inventory."""
import ast
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import sys

NODEKIT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(NODEKIT))
import fi_awg_subscription_runtime_inventory as inv


def literal(path,name):
    tree=ast.parse((NODEKIT/path).read_text())
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(name)


class SourceInventoryTest(unittest.TestCase):
    def test_pins_match_promotion(self):
        original=literal('fi_awg_unified_subscription_activate.py','SOURCE')
        advisory=literal('fi_awg_probe_advisory_release.py','SOURCE_BLOBS')
        self.assertEqual(inv.CURRENT,literal('fi_awg_unified_subscription_activate.py','NEW'))
        self.assertEqual(inv.ADVISORY,literal('fi_awg_probe_advisory_release.py','FIX'))
        self.assertEqual(inv.CURRENT_SOURCE,original)
        self.assertEqual(inv.ADVISORY_SOURCE,{**original,**{p:h for p,h in advisory.items() if p.endswith('.ts')}})

    def test_release_source_verified_and_drift_detected(self):
        real_fstat=os.fstat
        real_stat=Path.stat
        def root(s):
            return SimpleNamespace(st_uid=0,st_mode=s.st_mode,st_nlink=s.st_nlink,st_size=s.st_size)
        def digest(raw):
            return hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes(1)+raw).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            for name,attribute,label in (
                (inv.CURRENT,'CURRENT_SOURCE','APPROVED_20261120'),
                (inv.ADVISORY,'ADVISORY_SOURCE','APPROVED_20261216_ADVISORY'),
                (inv.BILLING_REFRESH,'BILLING_REFRESH_SOURCE','APPROVED_20261228_BILLING_REFRESH'),
            ):
                release=Path(d)/name
                release.mkdir()
                source=release/'worker.ts'
                source.write_bytes(b'approved')
                source.chmod(0o600)
                with patch.object(inv,attribute,{'worker.ts':digest(b'approved')}), patch.object(os,'fstat',side_effect=lambda fd:root(real_fstat(fd))), patch.object(Path,'stat',lambda self,*a,**k:root(real_stat(self,*a,**k))):
                    self.assertEqual(inv.worker_source(release),label)
                    source.write_bytes(b'changed')
                    self.assertEqual(inv.worker_source(release),'OTHER_REVIEW_REQUIRED')
                    source.write_bytes(b'approved')
                    source.chmod(0o644)
                    self.assertEqual(inv.worker_source(release),'OTHER_REVIEW_REQUIRED')
                    source.unlink()
                    source.symlink_to('/etc/hosts')
                    self.assertEqual(inv.worker_source(release),'OTHER_REVIEW_REQUIRED')
                    source.unlink()
                    self.assertEqual(inv.worker_source(release),'OTHER_REVIEW_REQUIRED')
            self.assertEqual(inv.worker_source(Path(d)/'unreviewed'),'OTHER_REVIEW_REQUIRED')


if __name__=='__main__':
    unittest.main()

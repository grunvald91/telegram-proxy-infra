import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fleet_catalog_parity as audit


class FleetCatalogParityTests(unittest.TestCase):
    def test_missing_and_family_coverage_are_distinct(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = b'fixture'
            (root / 'de-core').write_bytes(raw)
            (root / 'de-stable').write_text(hashlib.sha256(raw).hexdigest())
            policy = {'exact': ['private.example.org'], 'families': ['example.com']}
            def matrix(path, names):
                self.assertIn('capcut.com', names)
                self.assertIn('www.capcut.com', names)
                return {
                    'covered': dict.fromkeys(names, 'suffix'),
                    'exact-only': dict.fromkeys(names, 'exact'),
                    'unknown': dict.fromkeys(names, audit.UNKNOWN),
                    'missing': dict.fromkeys(names, 'missing'),
                }
            with patch.object(audit, 'parse', return_value=policy), patch.object(audit, 'coverage', side_effect=matrix):
                result = audit.summarize(root)
                self.assertTrue(result['source_stable_checkpoint_verified'])
                self.assertEqual(result['targets']['covered']['families'], {'covered': 1})
                self.assertEqual(result['targets']['exact-only']['families'], {'missing': 1})
                self.assertEqual(result['targets']['unknown']['exact'], {'unverified': 1})
                self.assertEqual(result['targets']['missing']['exact'], {'missing': 1})
                self.assertNotIn('private.example.org', str(result))
                self.assertFalse(result['wire_verified'])
                (root / 'de-stable').write_text('0' * 64)
                self.assertFalse(audit.summarize(root)['source_stable_checkpoint_verified'])

    def test_absent_source_is_not_an_empty_catalog(self):
        with TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                audit.summarize(Path(tmp))

import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('policy',Path(__file__).with_name('by-policy-source.py'))
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.rules=sorted(p.BY_PILOT | {'*.openai.com','flow.google','claude.ai','*.threads.net'})

    def test_digest_and_parity(self):
        raw=json.dumps(self.rules).encode()
        digest=hashlib.sha256(raw).hexdigest()
        self.assertEqual(p.validate(raw,digest),(digest,len(self.rules)))
        with self.assertRaisesRegex(ValueError,'digest_mismatch'):
            p.validate(raw+b' ','0'*64)

    def test_preserve_existing(self):
        for excluded in p.BY_PILOT:
            raw=json.dumps([n for n in self.rules if n!=excluded]).encode()
            with self.assertRaisesRegex(ValueError,'missing_existing_by'):
                p.validate(raw,hashlib.sha256(raw).hexdigest())

    def test_transport_preserves_exact_source_bytes(self):
        raw = json.dumps(self.rules, indent=2).encode() + b"\n"
        digest=hashlib.sha256(raw).hexdigest()
        bundle=p.encode_snapshot(raw,digest)
        self.assertEqual(p.decode_snapshot(bundle,digest),(raw,digest,len(self.rules)))
        with self.assertRaisesRegex(ValueError,'identity_mismatch'):
            p.decode_snapshot(bundle,'0'*64)

    def test_bad_rule(self):
        for rule in ('*','*.','Https://example.org','EXAMPLE.org','good.example\n'):
            raw=json.dumps(self.rules+[rule]).encode()
            with self.assertRaisesRegex(ValueError,'invalid_personal_policy_rule'):
                p.validate(raw,hashlib.sha256(raw).hexdigest())

    def test_wildcard_covers_pilot_exact_name(self):
        raw=json.dumps([n for n in self.rules if n!='www.youtube.com']+['*.youtube.com']).encode()
        self.assertEqual(p.validate(raw,hashlib.sha256(raw).hexdigest())[1],len(self.rules))


if __name__=='__main__':
    unittest.main()

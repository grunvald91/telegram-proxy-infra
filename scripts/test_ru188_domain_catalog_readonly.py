import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
def load(name, filename):
    spec=importlib.util.spec_from_file_location(name,HERE/filename)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
source=load("source","ru188-domain-catalog-readonly.py")
runner=load("runner","ru188-domain-catalog-validate.py")

def rules():
    return sorted(set(source.CONTROLS)|{f"route{i}.public-example.com" for i in range(270)}|
                  {f"family{i}.public-example.net" for i in range(80)}|
                  {f"*.family{i}.public-example.net" for i in range(80)})
def encode(items):
    raw=source.canonical(items)
    return raw,hashlib.sha256(raw).hexdigest()

class Tests(unittest.TestCase):
    def test_data_roundtrip(self):
        raw,sha=encode(rules())
        data=source.normalize(raw,sha)
        self.assertEqual(data,runner.validate(source.canonical(data)))
        self.assertEqual(set(runner.shared.personal_rules(data["catalog"])),set(rules()))
        self.assertEqual(set(data),{"schema_version","source","source_policy_sha256","canonical_policy_sha256","catalog_sha256","catalog"})
    def test_reject_dangerous_or_partial(self):
        for bad in (["foo.example"],rules()+["*.mnebyvpn.site"],rules()+["api.telegram.org"],
                    rules()+["*.unpaired.com"],rules()+["http://bad.com"],rules()+["foo.internal"],
                    rules()+["192.168.1.1"]):
            with self.assertRaises(ValueError):source.normalize(*encode(bad))
        with self.assertRaises(ValueError):source.normalize(encode(rules())[0],"0"*64)
    def test_reject_source_change(self):
        raw,sha=encode(rules())
        values=iter([("a",Path("/fixture"),sha),("b",Path("/fixture"),sha)])
        with self.assertRaises(ValueError):source.export(inspect_source=lambda:next(values),read=lambda _:raw)
    def test_runner_rejects_drift_or_other_fields(self):
        data=source.normalize(*encode(rules()))
        for bad in (data|{"secret":"not permitted"},data|{"catalog_sha256":"0"*64},data|{"source":"other"}):
            with self.assertRaises(ValueError):runner.validate(source.canonical(bad))

if __name__=="__main__":unittest.main()

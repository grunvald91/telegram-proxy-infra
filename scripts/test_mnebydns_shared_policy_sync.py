import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

path=Path(__file__).with_name("mnebydns-shared-policy-sync.py")
spec=importlib.util.spec_from_file_location("shared",path)
shared=importlib.util.module_from_spec(spec);spec.loader.exec_module(shared)

def source(sites=True):
    exact=sorted(set(shared.CONTROLS)|{"host"+str(i)+".example.net" for i in range(300)})
    roots={"family"+str(i)+".example.net" for i in range(75)}|{"googlevideo.com"}
    if sites:roots.add("chatgpt.site")
    def tpl(zone,pattern):
        return f'    template IN A {zone} {{\n        match {pattern}\n        answer "{{{{ .Name }}}} 30 IN A {shared.RU}"\n    }}\n'
    core="tls://.:853 {\n"
    core+="".join(tpl(h,"^"+h.replace(".","[.]")+"[.]$") for h in exact)
    core+=tpl(".","(?i)^(?:[a-z0-9-]+[.])*(?:"+"|".join(h.replace(".","[.]") for h in sorted(roots))+")[.]$")
    return (core+"}\n").encode()

class SyncTests(unittest.TestCase):
    def test_sites_and_all_descendants(self):
        snap=shared.compile_snapshot(source())
        self.assertIn("chatgpt.site",shared.personal_rules(snap["catalog"]))
        self.assertIn("*.chatgpt.site",shared.personal_rules(snap["catalog"]))
        self.assertTrue(shared.covered(snap["catalog"],"a.b.chatgpt.site"))
        for bad in ("evilchatgpt.site","chatgpt.site.evil.net","example.org"):
            self.assertFalse(shared.covered(snap["catalog"],bad))
    def test_add_and_remove(self):
        old=shared.compile_snapshot(source(False))
        new=shared.compile_snapshot(source())
        a=shared.personal_rules(old["catalog"]);b=shared.personal_rules(new["catalog"])
        self.assertEqual(shared.policy_delta(a,new),{"added":["*.chatgpt.site","chatgpt.site"],"removed":[],"changed":True})
        self.assertEqual(shared.policy_delta(b,old),{"added":[],"removed":["*.chatgpt.site","chatgpt.site"],"changed":True})
        self.assertFalse(shared.policy_delta(b[::-1],new)["changed"])
        self.assertNotEqual(old["policy_sha256"],new["policy_sha256"])
    def test_fail_closed(self):
        for bad in (source().replace(b"188.120.254.223",b"89.125.90.101",1),
                    source().replace(b"(?i)^(?:[a-z0-9-]+[.])*",b"(?i)^.*",1),
                    b"tls://.:853 {}"):
            with self.assertRaises(ValueError):shared.compile_snapshot(bad)
        snap=shared.compile_snapshot(source())
        snap["policy_sha256"]="0"*64
        with self.assertRaises(ValueError):shared.validate_snapshot(snap)
    def test_deterministic_artifacts(self):
        snap=shared.compile_snapshot(source())
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"policy"
            shared.snapshot_files(snap,out)
            self.assertEqual(shared.sha((out/"policy.json").read_bytes()),snap["policy_sha256"])
            self.assertEqual(json.loads((out/"snapshot.json").read_bytes()),snap)
            with self.assertRaises(FileExistsError):shared.snapshot_files(snap,out)

class RuntimeAdapterTests(unittest.TestCase):
    def test_existing_personal_release_full_snapshot(self):
        path=Path(__file__).with_name("mnebydns-google-de-personal.py")
        spec=importlib.util.spec_from_file_location("personal",path)
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        # Production policy floor is 500 rules. Include a real add/remove.
        old=["host"+str(i)+".example.net" for i in range(505)]
        desired=sorted((set(old)-{old[0]})|{"chatgpt.site","*.chatgpt.site"})
        raw=shared.canonical_json(desired)
        snap={"rules":desired,"core_sha256":"a"*64,"policy_sha256":shared.sha(raw)}
        result,added,removed=mod.full_policy(shared.canonical_json(old),snap)
        self.assertEqual(result,raw)
        self.assertEqual(added,["*.chatgpt.site","chatgpt.site"])
        self.assertEqual(removed,[old[0]])
        self.assertEqual(mod.full_policy(result,snap),(raw,[],[]))
        with self.assertRaises(RuntimeError):mod.full_policy(result,dict(snap,policy_sha256="b"*64))

if __name__=="__main__":unittest.main()

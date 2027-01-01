import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_enrollment_stage import target
import replacement_dns_catalog as dns

# Synthetic catalog exercises the renderer's complete-catalog bounds; it is
# never packaged as actual service source or substituted for real data.
def synthetic():
    return {"exact":sorted(set(dns.shared.CONTROLS)|{f"r{i}.public-example.com" for i in range(270)}),
            "families":sorted({f"f{i}.public-example.net" for i in range(80)})}

def review(t,c,commit="a"*40):
    return dict(schema_version=1,node_id=t["node_id"],stage_hostname=t["stage_hostname"],
                source_repository="grunvald91/telegram-proxy-infra",source_commit=commit,
                source_path="data/reviewed-domain-catalog.json",
                catalog_sha256=hashlib.sha256(dns.shared.canonical_json(c)).hexdigest(),
                approved_complete_catalog=True,subscriber_publication_allowed=False)

class ReplacementCatalog(unittest.TestCase):
    def test_only_complete_safe_private_candidate(self):
        for country in ("fi","de"):
            t=target(country);c=synthetic();r=review(t,c)
            files,manifest=dns.render(t,r,c)
            core=files["Corefile"].decode();nginx=files["nginx.conf"].decode()
            self.assertIn('IN A '+t["ssh_ipv4"],core)
            self.assertNotIn(dns.routes.FI,core)
            for kind in ("A","AAAA","CNAME","HTTPS","SVCB"):self.assertIn("template IN "+kind+" .",core)
            self.assertIn("bind 127.0.0.1",core);self.assertIn("listen 127.0.0.1:14443;",nginx)
            self.assertFalse(manifest["public_activation"]);self.assertFalse(manifest["customer_publication"])
            self.assertEqual(manifest["files"]["Corefile"],hashlib.sha256(files["Corefile"]).hexdigest())
            for wrong in ({"exact":["example.org"],"families":[]}, c|{"families":sorted(c["families"]+["mnebyvpn.site"])},
                          c|{"exact":sorted(c["exact"]+["api.telegram.org"])}):
                with self.assertRaises(ValueError):dns.render(t,review(t,wrong),wrong)
            for change in ({"approved_complete_catalog":False},{"source_path":"../Corefile"},{"subscriber_publication_allowed":True},
                           {"source_repository":"other/repo"},{"catalog_sha256":"f"*64}):
                with self.assertRaises(ValueError):dns.render(t,r|change,c)

    def test_read_only_git_object_not_dirty_checkout(self):
        with tempfile.TemporaryDirectory() as folder:
            repo=Path(folder);(repo/"data").mkdir()
            def git(*args):return subprocess.check_output(["git","-C",str(repo),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init");git("config","user.email","fixture@example.com");git("config","user.name","Fixture")
            git("remote","add","origin","https://github.com/grunvald91/telegram-proxy-infra.git")
            c=synthetic();path=repo/"data/reviewed-domain-catalog.json"
            path.write_text(json.dumps(c));git("add","data");git("commit","-m","reviewed test catalog")
            commit=git("rev-parse","HEAD");t=target();r=review(t,c,commit)
            path.write_text('{"exact":[],"families":[]}')
            self.assertEqual(dns.read_catalog(t,r,repo),c)
            with self.assertRaises(ValueError):dns.read_catalog(t,r|{"catalog_sha256":"b"*64},repo)
            git("remote","set-url","origin","https://github.com/other/repo.git")
            with self.assertRaises(ValueError):dns.read_catalog(t,r,repo)

if __name__=="__main__":unittest.main()

import datetime as dt, importlib.util, json, pathlib, tempfile, unittest
from unittest.mock import patch
p=pathlib.Path(__file__).with_name("final-delta.py")
spec=importlib.util.spec_from_file_location("delta",p);d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
class Test(unittest.TestCase):
    def test_known_sources_require_every_writer(self):
        for name in d.TARGETS:
            with tempfile.TemporaryDirectory() as td:
                path=pathlib.Path(td)/"gate.json"
                g={"schema_version":1,"source":name,"quiesced_at":dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00","Z"),"target_ready":True,"operator_approved":True,"no_dual_writers":True,"stopped_systemd":sorted(d.REQUIRED_SYSTEMD[name]),"stopped_docker":sorted(d.REQUIRED_DOCKER[name])}
                path.write_text(json.dumps(g))
                with patch.object(d.subprocess,"run",return_value=type("R",(),{"stdout":"inactive"})()),patch.object(d,"call",return_value="false"):
                    self.assertEqual(d.gate_check(name,path),g)
                    g["stopped_systemd"].pop();path.write_text(json.dumps(g))
                    with self.assertRaises(RuntimeError):d.gate_check(name,path)
    def test_explicit_data_only(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            (root/"current.json").write_text("{}")
            (root/"malicious.py").write_text("bad")
            (root/"executable").write_bytes(b"bad");(root/"executable").chmod(0o755)
            (root/"fake.dat").write_bytes(b"#!bad")
            (root/"skip.lock").write_bytes(b"lock")
            (root/"link").symlink_to(root/"current.json")
            with patch.object(d,"BASELINES",{"servgo155":[(str(root),"1970-01-01T00:00:00Z","data")]}),patch.object(d,"service_reference_scopes",return_value=[]):
                inventory,links,scopes,hash_bytes,excluded=d.selected_files("servgo155")
                self.assertEqual(len(inventory),1)
                self.assertEqual(len(links),1)
                self.assertTrue(next(iter(inventory.values()))["selected"])
                self.assertGreaterEqual(excluded,4)
    def test_force_full_legacy_and_reference(self):
        self.assertIn("/opt/id-bot/stats.db",[p for p,t,k in d.BASELINES["servgo155"]])
        self.assertIn("/opt/mishkin-krd-bot/data/bot.sqlite3",[p for p,t,k in d.BASELINES["ru188"]])
        self.assertTrue(all(k=="legacy-unit-config-reference" for p,t,k in d.service_reference_scopes("ru188")))
if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""Offline fixtures; no nginx, network, source or target mutations."""
import datetime as dt,importlib.util,json,tempfile,unittest
from pathlib import Path
p=Path(__file__).resolve().parent/"flight-only-sni-bridge.py"
spec=importlib.util.spec_from_file_location("bridge",p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class GuardTests(unittest.TestCase):
    def setUp(self):
        self.old=m.OLD_SHA;self.new=m.NEW_SHA;self.call=m.call
        self.raw=(b"map $ssl_preread_server_name $stream_443_backend {\n"
            b"    bandbook.site 127.0.0.1:8444;\n"
            b"    www.bandbook.site 127.0.0.1:8444;\n"
            b"    flight-profile.bandbook.site 127.0.0.1:8444;\n"
            b"    unrelated.example 127.0.0.1:9999;\n}\n")
        self.expected=self.raw.replace(b"flight-profile.bandbook.site 127.0.0.1:8444;",b"flight-profile.bandbook.site 62.173.154.194:443;")
        m.OLD_SHA=m.digest(self.raw);m.NEW_SHA=m.digest(self.expected)
    def tearDown(self):m.OLD_SHA=self.old;m.NEW_SHA=self.new;m.call=self.call
    def test_exact_only(self):
        out=m.propose(self.raw)
        self.assertEqual(out,self.expected)
        self.assertIn(b"bandbook.site 127.0.0.1:8444;",out)
        self.assertIn(b"www.bandbook.site 127.0.0.1:8444;",out)
        with self.assertRaises(RuntimeError):m.propose(self.raw+b"# concurrent edit\n")
        with self.assertRaises(RuntimeError):m.propose(self.raw+self.raw)
    def test_approval(self):
        with tempfile.TemporaryDirectory() as f:
            p=Path(f)/"approval.json"
            good={"schema_version":1,"source":"ru188","scope":"flight-profile-only","action":"apply","requested_utc":dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00","Z"),"operator_approved":True,"target_tls_verified":True,"old_writers_stopped":True,"original_sha256":m.OLD_SHA,"proposed_sha256":m.NEW_SHA}
            p.write_text(json.dumps(good));m.authorize(p,"apply")
            for bad in ({**good,"scope":"bandbook-all"},{**good,"operator_approved":False},{**good,"requested_utc":"2000-01-01T00:00:00Z"},{**good,"proposed_sha256":"0"*64}):
                p.write_text(json.dumps(bad))
                with self.assertRaises(RuntimeError):m.authorize(p,"apply")
    def test_real_web_not_preview(self):
        m.call=lambda args,timeout=30:'{"status":"ok","mode":"read-only-static-preview"}'
        with self.assertRaises(RuntimeError):m.probe(m.TARGET_IP)
        calls=[]
        def ok(args,timeout=30):
            calls.append(args)
            return '{"status":"ok"}' if args[-1].endswith("/health") else ""
        m.call=ok;m.probe(m.TARGET_IP)
        self.assertEqual(len(calls),3)
        for args in calls:
            self.assertIn(m.HOST+":443:"+m.TARGET_IP,args)
            self.assertNotIn("-k",args)
if __name__=="__main__":unittest.main()

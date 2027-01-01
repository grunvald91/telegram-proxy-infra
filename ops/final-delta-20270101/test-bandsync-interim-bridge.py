import hashlib,importlib.util,re,unittest
from pathlib import Path
p=Path(__file__).with_name("bandsync-interim-bridge.py")
spec=importlib.util.spec_from_file_location("bridge",p);bridge=importlib.util.module_from_spec(spec);spec.loader.exec_module(bridge)
def block(name):return "\n    location /"+name+"/ {\n        proxy_pass http://127.0.0.1:8787;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }"
RAW=("server {\n  location /opaque-fixture { proxy_pass http://synthetic; }"+block("sync")+block("audio")+"\n  location / { root /synthetic; }\n}\n").encode()
class Tests(unittest.TestCase):
 def setUp(self):
  self.old,self.blocks=bridge.OLD,bridge.BLOCKS
  bridge.OLD=bridge.digest(RAW);bridge.BLOCKS={n:bridge.digest(block(n).lstrip('\n').encode()) for n in ("sync","audio")}
 def tearDown(self):bridge.OLD,bridge.BLOCKS=self.old,self.blocks
 def test_scope(self):
  out=bridge.propose(RAW)
  self.assertEqual(out.count(b"https://62.173.154.194:9443"),2)
  self.assertEqual(out.count(b"proxy_ssl_verify on;"),2)
  self.assertEqual(out.count(b"proxy_ssl_session_reuse off;"),2)
  self.assertEqual(out.count(b"X-Forwarded-For $remote_addr;"),2)
  self.assertIn(b"location /opaque-fixture { proxy_pass http://synthetic; }",out)
  self.assertIn(b"location / { root /synthetic; }",out)
 def test_hash_drift(self):
  with self.assertRaises(RuntimeError):bridge.propose(RAW+b" ")
 def test_block_drift(self):
  bridge.BLOCKS["audio"]="0"*64
  with self.assertRaises(RuntimeError):bridge.propose(RAW)
if __name__=="__main__":unittest.main()

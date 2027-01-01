#!/usr/bin/env python3
"""Synthetic-only alternate relay fixture endpoints. No actual state/key/Telegram.
DE: WS 28797 + signed inspected fixture 28799. Planeta: decoy HTTP 28798."""
import argparse,base64,datetime as dt,hashlib,hmac,http.server,importlib.util,json,os,pathlib,re,socket,struct,threading,types
from pathlib import Path
ID="00000000-0000-4000-8000-0123456789ab"
KEY_ID="00000000-0000-4000-8000-0123456789ac"
WS_MARKER=b"BANDBOOK-WS-SYNTHETIC-V1"
DECOY_MARKER=b"BANDBOOK-DECOY-PROBE-V1\n"
class Quiet(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def reply(self,status,raw=b"",ctype="text/plain"):
  self.send_response(status);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(raw)));self.end_headers()
  if self.command!="HEAD":self.wfile.write(raw)
class Decoy(Quiet):
 def do_GET(self):
  if self.headers.get("Host") not in {"bandbook.site","www.bandbook.site"}:self.reply(421);return
  if self.path!="/_migration-decoy-probe":self.reply(404);return
  self.reply(200,DECOY_MARKER)
 do_HEAD=do_GET
 def do_POST(self):self.reply(405)
class WS(Quiet):
 protocol_version="HTTP/1.1"
 def do_GET(self):
  if self.path!="/_migration-ws-probe" or self.headers.get("Host")!="bandbook.site":self.reply(404);return
  key=self.headers.get("Sec-WebSocket-Key","")
  try:assert len(base64.b64decode(key,validate=True))==16
  except Exception:self.reply(400);return
  if self.headers.get("Upgrade","").lower()!="websocket" or "upgrade" not in self.headers.get("Connection","").lower():self.reply(400);return
  accept=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
  self.send_response(101);self.send_header("Upgrade","websocket");self.send_header("Connection","Upgrade");self.send_header("Sec-WebSocket-Accept",accept);self.end_headers();self.wfile.flush()
  self.connection.settimeout(4)
  def read(n):
   b=b""
   while len(b)<n:
    t=self.rfile.read(n-len(b))
    if not t:raise EOFError()
    b+=t
   return b
  h=read(2);assert h[0]==0x81 and h[1]&0x80 and (h[1]&0x7f)<126
  mask=read(4);raw=read(h[1]&0x7f);clear=bytes(x^mask[i%4] for i,x in enumerate(raw));assert clear==WS_MARKER
  self.wfile.write(bytes([0x81,len(clear)])+clear);self.wfile.flush();self.close_connection=True
def signed_fixture(path,keyfile):
 spec=importlib.util.spec_from_file_location("held_node",path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 key=bytes.fromhex(keyfile.read_text().strip());assert len(key)==32
 a=m.Agent.__new__(m.Agent);a.lock=threading.RLock();a.key=key;a.child=types.SimpleNamespace(poll=lambda:None);a.reality_public=None
 a.state={ID:{"revision":7,"enabled":True,"expiresAt":(m.utcnow()+dt.timedelta(hours=1)).isoformat(),"credential":KEY_ID}}
 def fail(*args):raise RuntimeError("synthetic fixture forbids all mutation/sweep")
 a.operation=fail;a.sweep=fail;a._commit=fail
 m.AGENT=a;m.PRIVATE_RPC_GATE=keyfile.parent/"fixture-apply-gate-MUST-NOT-EXIST"
 assert not m.PRIVATE_RPC_GATE.exists()
 os.environ["MNEBYVPN_PLANETA_RPC_LISTENER"]="yes"
 return m.PrivateLoopbackRequestHandler
def main():
 p=argparse.ArgumentParser();p.add_argument("--side",required=True,choices=["de","planeta"]);p.add_argument("--held-node-source",type=Path);p.add_argument("--synthetic-key-file",type=Path);a=p.parse_args()
 if a.side=="de":
  handlers=[(28797,WS),(28799,signed_fixture(a.held_node_source,a.synthetic_key_file))]
 else:handlers=[(28798,Decoy)]
 servers=[]
 try:
  for port,handler in handlers:
   s=http.server.ThreadingHTTPServer(("127.0.0.1",port),handler);s.daemon_threads=True;servers.append(s)
  for s in servers:threading.Thread(target=s.serve_forever,daemon=True).start()
  threading.Event().wait()
 finally:
  for s in servers:s.server_close()
if __name__=="__main__":main()

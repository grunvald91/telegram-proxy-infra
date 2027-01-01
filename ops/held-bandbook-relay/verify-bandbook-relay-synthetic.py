#!/usr/bin/env python3
"""Verify three rounds on alternate private loopbacks only. No actual user URI."""
import argparse,base64,hashlib,hmac,http.client,json,secrets,socket,struct,time,urllib.request,urllib.error
from pathlib import Path
ID="00000000-0000-4000-8000-0123456789ab"
KEY_ID="00000000-0000-4000-8000-0123456789ac"
WS_MARKER=b"BANDBOOK-WS-SYNTHETIC-V1"
DECOY_MARKER=b"BANDBOOK-DECOY-PROBE-V1\n"
def read_exact(s,n):
 b=b""
 while len(b)<n:
  d=s.recv(n-len(b))
  if not d:raise EOFError()
  b+=d
 return b
def ws_round():
 key=base64.b64encode(secrets.token_bytes(16)).decode()
 with socket.create_connection(("127.0.0.1",28796),4) as s:
  s.settimeout(4)
  raw=("GET /_migration-ws-probe HTTP/1.1\r\nHost: bandbook.site\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "+key+"\r\nSec-WebSocket-Version: 13\r\n\r\n").encode();s.sendall(raw)
  head=b""
  while not head.endswith(b"\r\n\r\n"):
   head+=read_exact(s,1);assert len(head)<8192
  rows=head.decode().split("\r\n");assert rows[0].startswith("HTTP/1.1 101 ")
  headers=dict(x.split(": ",1) for x in rows[1:] if ": " in x)
  expected=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
  assert {k.lower():v for k,v in headers.items()}["sec-websocket-accept"]==expected
  mask=secrets.token_bytes(4);payload=bytes(x^mask[i%4] for i,x in enumerate(WS_MARKER))
  s.sendall(bytes([0x81,0x80|len(payload)])+mask+payload)
  h=read_exact(s,2);assert h==bytes([0x81,len(WS_MARKER)]) and read_exact(s,len(WS_MARKER))==WS_MARKER
def rpc(key,op="inspect",signed=True):
 b=json.dumps({"op":op,"id":ID,"ts":int(time.time())}).encode()
 sig=hmac.new(key,b,hashlib.sha256).hexdigest() if signed else "0"*64
 r=urllib.request.Request("http://127.0.0.1:28799/v1/provision",data=b,headers={"Content-Type":"application/json","X-Mnebyvpn-Signature":sig},method="POST")
 try:
  with urllib.request.urlopen(r,timeout=4) as s:return s.status,json.load(s)
 except urllib.error.HTTPError as e:return e.code,json.load(e)
def decoy(method,path,host):
 c=http.client.HTTPConnection("127.0.0.1",28798,timeout=4)
 try:
  c.request(method,path,headers={"Host":host,"Connection":"close"});r=c.getresponse();return r.status,r.read(4096)
 finally:c.close()
def main():
 p=argparse.ArgumentParser();p.add_argument("--side",required=True,choices=["de","planeta"]);p.add_argument("--synthetic-key-file",type=Path);a=p.parse_args()
 if a.side=="planeta":key=bytes.fromhex(a.synthetic_key_file.read_text().strip());assert len(key)==32
 for i in range(3):
  if a.side=="planeta":
   ws_round();status,j=rpc(key);assert status==200 and j["revision"]==7 and j["enabled"] is True and j["credential"]==KEY_ID and dt_valid(j["expiresAt"])
   assert rpc(key,signed=False)[0]==401 and rpc(key,op="apply")[0]==503
   proof={"ws_upgrade_echo":True,"signed_synthetic_inspect":True,"unauth401":True,"apply_held503":True}
  else:
   assert decoy("GET","/_migration-decoy-probe","bandbook.site")== (200,DECOY_MARKER)
   assert decoy("POST","/_migration-decoy-probe","bandbook.site")[0]==405
   assert decoy("GET","/_migration-decoy-probe","wrong.invalid")[0]==421
   assert decoy("GET","/sync/pull","bandbook.site")[0]==404 and decoy("GET","/audio/file/fixture","bandbook.site")[0]==404
   proof={"reverse_decoy_marker":True,"negative_methods_hosts_paths":True}
  print(json.dumps({"round":i+1,**proof}),flush=True)
  if i<2:time.sleep(5)
def dt_valid(x):
 import datetime
 try:return datetime.datetime.fromisoformat(x.replace("Z","+00:00"))>datetime.datetime.now(datetime.timezone.utc)
 except Exception:return False
if __name__=="__main__":main()

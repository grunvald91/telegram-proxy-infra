#!/usr/bin/env python3
"""Run only on DE with one-use encrypted *synthetic* auth payload via stdin.
No real customer token, no actual production endpoint, no paid calls."""
import socket,struct,http.client,json,subprocess,time,secrets,os,base64,hashlib,hmac,sys
from pathlib import Path
w=Path('/run/mneby-frp-held-alt-rehearsal')
old='mnebyvpn-web-relocated-tunnel.service'
units=('mneby-frp-alt-rehearsal-server','mneby-frp-alt-rehearsal-visitor')
def run(a):return subprocess.check_output(a,stderr=subprocess.DEVNULL,timeout=15)
def pid(n):return run(['systemctl','show',n,'--property=MainPID','--value']).strip()
def links():
 return {x.split()[4] for x in run(['ss','-H','-nt']).decode().splitlines() if len(x.split())>4 and x.split()[0]=='ESTAB' and x.split()[3].endswith(':41907') and x.split()[4].startswith('62.173.154.194:')}
def read_exact(s,n):
 b=b''
 while len(b)<n:
  part=s.recv(n-len(b))
  if not part:raise EOFError()
  b+=part
 return b
def receive(s):
 kind=read_exact(s,1);length=struct.unpack('!I',read_exact(s,4))[0];assert 4<=length<=65536
 return kind,read_exact(s,length-4)
def send(s,k,b):s.sendall(k+struct.pack('!I',len(b)+4)+b)
def auth(pg,password):
 user='planeta_profile_hold_ro'
 startup=struct.pack('!I',196608)+b'user\0'+user.encode()+b'\0database\0mnebyvpn_stage\0\0'
 pg.sendall(struct.pack('!I',len(startup)+4)+startup)
 nonce=base64.b64encode(secrets.token_bytes(18)).decode()
 first='n='+user+',r='+nonce; expected=None;verified=False
 while True:
  k,b=receive(pg)
  if k==b'E':raise RuntimeError('synthetic PG auth denied')
  if k==b'Z':assert verified;return
  if k!=b'R':continue
  code=struct.unpack('!I',b[:4])[0]
  if code==10:
   assert b'SCRAM-SHA-256' in b[4:].split(b'\0')
   initial=('n,,'+first).encode()
   send(pg,b'p',b'SCRAM-SHA-256\0'+struct.pack('!I',len(initial))+initial)
  elif code==11:
   sf=b[4:].decode();a=dict(x.split('=',1) for x in sf.split(','))
   assert set(a)=={'r','s','i'} and a['r'].startswith(nonce) and len(a['r'])>len(nonce)
   count=int(a['i']);assert 4096<=count<=500000
   fin='c=biws,r='+a['r'];msg=(first+','+sf+','+fin).encode()
   salted=hashlib.pbkdf2_hmac('sha256',password.encode(),base64.b64decode(a['s'],validate=True),count)
   client=hmac.new(salted,b'Client Key',hashlib.sha256).digest()
   stored=hashlib.sha256(client).digest();sig=hmac.new(stored,msg,hashlib.sha256).digest()
   proof=bytes(x^y for x,y in zip(client,sig))
   server=hmac.new(salted,b'Server Key',hashlib.sha256).digest()
   expected=hmac.new(server,msg,hashlib.sha256).digest()
   send(pg,b'p',(fin+',p='+base64.b64encode(proof).decode()).encode())
  elif code==12:
   v=b[4:].decode();assert expected and v.startswith('v=')
   assert hmac.compare_digest(base64.b64decode(v[2:],validate=True),expected);verified=True
  elif code==0:assert verified
  else:raise RuntimeError('unexpected PG auth method')
def pg_round(password,negative):
 with socket.create_connection(('127.0.0.1',25433),4) as pg:
  pg.settimeout(8);auth(pg,password)
  def query(sql):
   send(pg,b'Q',sql.encode()+b'\0');rows=[];errors=[]
   while True:
    k,b=receive(pg)
    if k==b'D':
     assert struct.unpack('!H',b[:2])[0]==1
     n=struct.unpack('!I',b[2:6])[0];assert n==len(b)-6;rows.append(b[6:].decode())
    if k==b'E':errors.extend(x[1:].decode() for x in b.split(b'\0') if x.startswith(b'C'))
    if k==b'Z':return rows,errors
  assert query('SELECT id FROM planeta_profile_hold.marker;')==(['20270101'],[])
  assert query('SHOW default_transaction_read_only;')==(['on'],[])
  if negative:
   rows,errors=query("INSERT INTO planeta_profile_hold.marker VALUES(20270102);");assert not rows and any(e in errors for e in ('25006','42501'))
   assert query('SELECT count(*) FROM planeta_profile_hold.marker;')==(['1'],[])
  send(pg,b'X',b'')
def http_round(port,path,method='GET',body=None,headers=None):
 c=http.client.HTTPConnection('127.0.0.1',port,timeout=6)
 try:
  c.request(method,path,body=body,headers={'Connection':'close',**(headers or {})})
  r=c.getresponse();return r.status,json.loads(r.read(4096))
 finally:c.close()
def main():
 raw=sys.stdin.buffer.read(257);assert len(raw)==256
 private=w/'exchange.key';assert private.is_file() and not private.is_symlink()
 try:
  result=subprocess.run(['openssl','pkeyutl','-decrypt','-inkey',str(private),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=15).stdout
 finally:
  private.unlink(missing_ok=True);(w/'exchange.pub').unlink(missing_ok=True)
 d=json.loads(result);assert set(d)=={'p','b'} and len(d['p'])==48 and len(d['b'])==64 and all(set(x)<=set('0123456789abcdef') for x in d.values())
 oldpid=pid(old);ids=tuple(pid(x) for x in units);initial=links()
 assert int(oldpid)>0 and all(int(x)>0 for x in ids) and initial
 for i in range(3):
  pg_round(d['p'],i==0)
  print(json.dumps({'round':i+1,'pg_wire_scram_marker_and_readonly_pass':True}),flush=True)
  code,data=http_round(28793,'/healthz');assert code==200 and data.get('ownerTradeNoticesEnabled') is False
  assert http_round(28793,'/readyz')[0]==200
  assert http_round(28793,'/webhooks/telegram','POST',b'{}',{'Content-Type':'application/json'})[0]==401
  code,data=http_round(28794,'/readyz');assert code==200 and data.get('mode')=='profile-read-only'
  assert http_round(28794,'/profile','POST',b'{}')[0]==401
  body=b'{"entitlementId":"00000000-0000-4000-8000-0123456789ab"}'
  assert http_round(28794,'/profile','POST',body,{'Authorization':'Bearer '+d['b'],'Content-Type':'application/json'})==(200,{'profile':None})
  assert http_round(28794,'/guest-trial','POST',b'{}',{'Authorization':'Bearer '+d['b']})[0]==503
  assert tuple(pid(x) for x in units)==ids and initial & links() and pid(old)==oldpid
  print(json.dumps({'round':i+1,'synthetic_pg_marker':True,'readonly_default':True,'cabinet_ready':True,'cabinet_unauth401':True,'profile_readonly_ready':True,'profile_unauth401':True,'profile_synthetic_unknown200':True,'guest_write503':True,'same_frp_processes':True,'same_planeta_tcp_session':True,'old_tunnel_unchanged':True}),flush=True)
  if i<2:time.sleep(5)
 print('MNEBY_ACTUAL_IMAGE_HELD_FRP_THREE_ROUNDS_PASS',flush=True)
if __name__=='__main__':
 try:main()
 except Exception as e:print('MNEBY_HELD_FRP_VERIFY_BLOCKED:'+type(e).__name__,file=sys.stderr);sys.exit(2)

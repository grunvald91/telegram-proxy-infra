#!/usr/bin/env python3
"""Exact DE callback reopen after reviewed new authority, keep FI unpublished.
No payment event, valid webhook, token or URI output. Roll back to held503 on failure.
"""
import argparse,datetime as dt,fcntl,hashlib,http.client,json,os,re,socket,ssl,stat,subprocess,sys,time
from pathlib import Path
D=Path("/root/mneby-de-callback-fence-held-20270102")
F={"mnebyvpn-telegram-8443.conf":("aa87dbb6a0c92b335f4b9128f5c62a563843d2e3b57fb3c72c41fba1ca37c9d9","4b4c7abb4387093b6a905086c411f058266179e6fff0c5035b933f70a2d9710e","cdn.servgo.ru",8443,"89.125.90.101"),"mnebyvpn-relocated.conf":("46fe8d56c1909353c37a9eec6c0e3f9925e4a69f4a11e290293388fe92082cf1","e0f3affc7277bc0b943aaffb89527f5dbac21367c6a5584caac262ae8eb6c49b","mnebyvpn.site",18449,"127.0.0.1")}
def req(x,m):
 if not x:raise RuntimeError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def sh(*a):return subprocess.check_output(a,text=True,stderr=subprocess.DEVNULL,timeout=30).strip()
def active(n):return subprocess.run(["systemctl","is-active","--quiet",n],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
def render(raw):
 s=raw.decode("utf8")
 block=re.compile(r"(?ms)^([ \t]*upstream[ \t]+ru188_web_8794[ \t]*\{.*?\n[ \t]*\})")
 hit=block.findall(s);req(len(hit)==1,"exact old named upstream absent")
 new,n=re.subn(r"(?m)(^[ \t]*server[ \t]+)10[.]66[.]77[.]2:8794(?=[ \t;])",r"\g<1>127.0.0.1:8794",hit[0])
 req(n==1,"old named server identity drift")
 s=s.replace(hit[0],new,1)
 s,n=re.subn(r"(?m)(^[ \t]*proxy_pass[ \t]+)http://ru188_web_8794/webhooks/telegram(?=[ \t;])",r"\g<1>http://127.0.0.1:8793/webhooks/telegram",s)
 req(n==1 and "10.66.77.2:8794" not in s,"old callback route drift")
 return s.encode()
def callback(raw):
 loc=[m.group(1).strip().split() for m in re.finditer(rb"(?m)^\s*location\s+([^\n{]+)\s*{",raw) if b"telegram" in m.group(1).lower() and (b"webhook" in m.group(1).lower() or b"callback" in m.group(1).lower())]
 req(len(loc)==1 and loc[0][0]==b"=" and re.fullmatch(rb"/[A-Za-z0-9._/-]+",loc[0][-1]),"exact callback location identity")
 return loc[0][-1].decode()
def post_local(port,path):
 c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
 try:c.request("POST",path,body=b"",headers={"Content-Length":"0"});r=c.getresponse();r.read(4096);return r.status
 finally:c.close()
class FixedTLS(http.client.HTTPSConnection):
 def __init__(self,host,port,ip):
  super().__init__(host,port,timeout=6,context=ssl.create_default_context());self.ip=ip
 def connect(self):
  self.sock=self._context.wrap_socket(socket.create_connection((self.ip,self.port),self.timeout),server_hostname=self.host)
def post_tls(host,port,ip,path):
 c=FixedTLS(host,port,ip)
 try:c.request("POST",path,body=b"",headers={"Content-Length":"0","Host":host});r=c.getresponse();r.read(4096);return r.status
 finally:c.close()
def put(p,data,st):
 t=p.with_name("."+p.name+".de-final-tmp")
 fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
 os.chown(t,st.st_uid,st.st_gid);os.chmod(t,stat.S_IMODE(st.st_mode));os.replace(t,p)
def gate(g,now):
 req(set(g)=={"schema_version","source","approved_at","operator_approved","old_writers_fenced","target_authority_verified","target_web_and_cabinet_verified","de_role_proof_sha256","final_manifest_sha256","callback_reopen_authorized"} and g["schema_version"]==1 and g["source"]=="de89" and all(g[k] is True for k in ("operator_approved","old_writers_fenced","target_authority_verified","target_web_and_cabinet_verified","callback_reopen_authorized")),"wrong callback gate")
 req(all(re.fullmatch("[a-f0-9]{64}",g[k]) for k in ("de_role_proof_sha256","final_manifest_sha256")) and -30<=(now-dt.datetime.fromisoformat(g["approved_at"].replace("Z","+00:00"))).total_seconds()<=900,"stale/invalid gate")
def reopen(g):
 req((D/"FENCE_ACTIVE").is_file() and (D/"DE-WEB-WRITERS-POSSIBLY-STARTED").is_file() and not (D/"DE-CALLBACKS-REOPENED").exists(),"held callback state missing")
 proof=(D/"DE-FINAL-ROLE-PROOF.json").read_bytes();req(sha(proof)==g["de_role_proof_sha256"] and json.loads(proof)["final_manifest_sha256"]==g["final_manifest_sha256"],"wrong DE role proof")
 req(active("mnebyvpn-web-relocated.service") and active("mneby-controller-frp-de-final.service") and not active("mnebyvpn-web-relocated-tunnel.service"),"new DE backend not active")
 rows=[]
 for n,(orig_hash,held_hash,host,port,ip) in F.items():
  p=Path("/etc/nginx/sites-available")/n;held=(D/(n+".held")).read_bytes();orig=(D/(n+".original")).read_bytes()
  req(sha(held)==held_hash and sha(orig)==orig_hash and p.read_bytes()==held and p.is_file() and not p.is_symlink(),"held/original config drift")
  new=render(orig) if n=="mnebyvpn-telegram-8443.conf" else orig
  if n=="mnebyvpn-telegram-8443.conf":
   req(bool(re.search(rb"(?ms)location\s+/\s*\{[^{}]*return\s+404\s*;",orig)),"original CDN non-payment fallback drift")
  rows.append((p,held,new,p.stat(),host,port,ip,callback(orig)))
 req(post_local(8793,"/webhooks/telegram")==401,"direct cabinet auth-negative not 401")
 pay={path:post_local(8792,path) for path in ("/webhooks/yookassa","/webhooks/prodamus")}
 req(all(400<=v<500 or v==503 for v in pay.values()),"payment invalid request unexpectedly accepted")
 try:
  for p,held,new,st,*_ in rows:put(p,new,st)
  sh("nginx","-t");sh("systemctl","reload","nginx")
  for _ in range(10):
   time.sleep(1)
   try:
    checks=[post_tls(host,port,ip,path) for _,_,_,_,host,port,ip,path in rows]
    payment_codes=[[post_tls(host,port,ip,path) for path in pay] for _,_,_,_,host,port,ip,_ in rows]
    # Historical CDN vhost intentionally return404 for all non-subscription root paths; payment belongs to relocated site.
    if checks==[401,401] and payment_codes==[[404,404],list(pay.values())]:break
   except Exception:continue
  else:
   print(json.dumps({"telegram_negative_statuses":locals().get("checks"),"payment_negative_statuses_by_vhost":locals().get("payment_codes"),"local_payment_statuses":list(pay.values())}),flush=True)
   raise RuntimeError("public callback negative proof failed")
  (D/"DE-CALLBACKS-REOPENED").touch(mode=0o600)
  print(json.dumps({"de_callbacks_reopened":True,"telegram_auth_negative401":2,"payment_invalid_status_matches_local":2,"legacy_cdn_nonpayment404":2,"payment_provider_called":False,"old_ru_callback_upstream_removed":True,"config_hashes":{p.name:sha(new) for p,_,new,*_ in rows}}))
 except BaseException:
  for p,held,new,st,*_ in rows:put(p,held,st)
  sh("nginx","-t");sh("systemctl","reload","nginx")
  print("DE_CALLBACK_REOPEN_FAILED_RESTORED_503_FENCE",flush=True);raise
def selftest():
 raw=b"""upstream ru188_web_8794 {
    server 10.66.77.2:8794;
}
server {
    location = /synthetic/telegram/webhook {
        proxy_pass http://ru188_web_8794/webhooks/telegram;
    }
}
"""
 x=render(raw)
 assert b"127.0.0.1:8794" in x and b"http://127.0.0.1:8793/webhooks/telegram" in x and b"10.66.77.2" not in x
 assert callback(raw)=="/synthetic/telegram/webhook"
 print("DE_CALLBACK_REOPEN_FIXTURE_PASS")
def main():
 p=argparse.ArgumentParser();p.add_argument("--selftest",action="store_true");p.add_argument("--gate",type=Path);a=p.parse_args()
 if a.selftest:return selftest()
 os.umask(0o077);req(os.geteuid()==0,"root only")
 st=a.gate.lstat();req(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600 and st.st_size<16000,"unsafe gate")
 g=json.loads(a.gate.read_text());gate(g,dt.datetime.now(dt.timezone.utc))
 ad=json.loads(sh("ip","-j","-4","addr","show"));req(any(i.get("local")=="89.125.90.101" for x in ad for i in x.get("addr_info",[])),"wrong DE")
 with (D/"DE-FINAL-WEB-LOCK").open("a") as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);reopen(g)
if __name__=="__main__":
 try:main()
 except Exception as e:print("DE_CALLBACK_REOPEN_BLOCKED:"+(str(e) if isinstance(e,RuntimeError) else type(e).__name__),file=sys.stderr);sys.exit(2)

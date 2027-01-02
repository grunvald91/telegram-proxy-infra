#!/usr/bin/env python3
"""DE BY customer meter: exact fence and loopback proxy, never owner BY service."""
import argparse,ctypes,datetime as dt,fcntl,hashlib,json,os,pathlib,re,shutil,stat,subprocess,sys,time,urllib.parse,uuid
from pathlib import Path
ROOT=Path("/run/mneby-by-de-cutover");C="mnebydns-by-de-customer.service";O="mnebydns-by-dot.service";S="mneby-by-meter-planeta.socket";P="mneby-by-meter-planeta.service"
CRED=Path("/run/credentials/mnebydns-by-de-customer.service/meter-dsn")
C_HASH="6264b2c0ac04873d0380aae6f3f1597852822b95d68798c45eda762f5d6a78b4"
O_HASH="48ae3a83397e1a19fcc37fd9bf186573e51489967f6b7bd783cd211319f38745"
UNITDIR=Path("/etc/systemd/system")
SOCKET="[Unit]\nDescription=Held BY meter exact loopback\n[Socket]\nListenStream=127.0.0.1:18865\nAccept=no\nService=mneby-by-meter-planeta.service\n[Install]\nWantedBy=sockets.target\n"
SERVICE="[Unit]\nDescription=BY meter to authenticated DE-local FRP DB visitor\nRequires=mneby-by-meter-planeta.socket\nAfter=mneby-by-meter-planeta.socket\n[Service]\nExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:55433\nNoNewPrivileges=yes\nDynamicUser=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nRestrictAddressFamilies=AF_INET AF_UNIX\nIPAddressDeny=any\nIPAddressAllow=127.0.0.0/8\n"
def req(x,m):
 if not x:raise RuntimeError(m)
def run(a,timeout=30,check=True):
 p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout)
 if check and p.returncode:raise RuntimeError("exact command failed")
 return p.stdout.strip()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def active(u):return run(["systemctl","is-active",u],check=False)=="active"
def port(n):
 rows=run(["ss","-H","-ltn",f"sport = :{n}"]).splitlines()
 return [x.split()[3] for x in rows if len(x.split())>=5]
def identity():
 a=json.loads(run(["ip","-j","-4","addr","show"]))
 req(any(i.get("local")=="89.125.90.101" for x in a for i in x.get("addr_info",[])),"wrong DE")
 req(sha(UNITDIR/C)==C_HASH and sha(UNITDIR/O)==O_HASH,"DE unit identity drift")
 req(active(O) and bool(port(18857)),"owner BY service not active")
def protected(p):
 s=p.lstat();req(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and s.st_size<65536 and not p.is_symlink(),"unsafe gate/journal")
 return json.loads(p.read_text())
def write(p,s,mode=0o600):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 with os.fdopen(fd,"w") as f:f.write(s);f.flush();os.fsync(f.fileno())
def validate(g,mode,now):
 req(set(g)=={"schema_version","source","operation_id","approved_at","mode","operator_approved","target_ready","old_writers_fenced","target_authority_verified","old_authority_verified","target_never_accepted_writes"} and g["schema_version"]==1 and g["source"]=="de89" and g["mode"]==mode and g["operator_approved"] is True and g["target_ready"] is True,"wrong gate")
 req(str(uuid.UUID(g["operation_id"]))==g["operation_id"],"invalid operation")
 req(-30<=(now-dt.datetime.fromisoformat(g["approved_at"].replace("Z","+00:00"))).total_seconds()<=900,"stale gate")
 if mode=="fence":req(g["target_never_accepted_writes"] is True and g["target_authority_verified"] is False,"fence state invalid")
 if mode in ("repoint","enable","verify-enable"):req(g["old_writers_fenced"] is True and g["target_authority_verified"] is True and g["old_authority_verified"] is False,"new authority not verified")
 if mode=="hold-proxy":req(g["target_never_accepted_writes"] is True,"possible new writes")
 if mode=="rollback":req(g["old_authority_verified"] is True and g["target_never_accepted_writes"] is True and g["target_authority_verified"] is False,"unsafe rollback")
def validate_dsn(raw):
 u=urllib.parse.urlsplit(raw.strip())
 req(u.scheme in ("postgres","postgresql") and u.hostname=="127.0.0.1" and u.port==18865 and urllib.parse.unquote(u.username or "")=="mnebyvpn_by_de_dns_node" and u.path=="/mnebyvpn_stage" and bool(u.password),"exact source credential identity drift")
 return raw.strip()
def role_check(raw):
 # Standard libpq only, password never passed argv or emitted.
 try:lib=ctypes.CDLL("libpq.so.5")
 except OSError:raise RuntimeError("official libpq.so.5 unavailable")
 for name,args,ret in [("PQconnectdb",[ctypes.c_char_p],ctypes.c_void_p),("PQstatus",[ctypes.c_void_p],ctypes.c_int),("PQexec",[ctypes.c_void_p,ctypes.c_char_p],ctypes.c_void_p),("PQresultStatus",[ctypes.c_void_p],ctypes.c_int),("PQgetvalue",[ctypes.c_void_p,ctypes.c_int,ctypes.c_int],ctypes.c_char_p),("PQclear",[ctypes.c_void_p],None),("PQfinish",[ctypes.c_void_p],None)]:
  f=getattr(lib,name);f.argtypes=args;f.restype=ret
 old=os.environ.get("PGCONNECT_TIMEOUT");os.environ["PGCONNECT_TIMEOUT"]="5"
 c=lib.PQconnectdb(validate_dsn(raw).encode())
 try:
  req(bool(c) and lib.PQstatus(c)==0,"meter role connection failed")
  for sql,expect in [(b"BEGIN READ ONLY",None),(b"SELECT current_user='mnebyvpn_by_de_dns_node' AND current_database()='mnebyvpn_stage' AND has_function_privilege(current_user,'public.belarus_de_dns_meter(text,text,uuid)','EXECUTE') AND current_setting('transaction_read_only')='on'",b"t"),(b"ROLLBACK",None)]:
   r=lib.PQexec(c,sql)
   try:req(bool(r) and lib.PQresultStatus(r)==(2 if expect else 1) and (expect is None or lib.PQgetvalue(r,0,0)==expect),"meter role proof failed")
   finally:
    if r:lib.PQclear(r)
 finally:
  if c:lib.PQfinish(c)
  if old is None:os.environ.pop("PGCONNECT_TIMEOUT",None)
  else:os.environ["PGCONNECT_TIMEOUT"]=old
def status(p,s):
 tmp=p.with_suffix(".tmp");write(tmp,json.dumps(s,sort_keys=True)+"\n");os.replace(tmp,p)
def fence(journal,dsn):
 req(not journal.exists() and not dsn.exists() and active(C) and bool(port(18859)) and port(18865)==["127.0.0.1:18865"],"BY source not exact active")
 req(CRED.is_file() and not CRED.is_symlink() and CRED.stat().st_size<=4096,"meter credential unavailable")
 # Prove libpq available and role works before entering any outage.
 raw=validate_dsn(CRED.read_text());role_check(raw);write(dsn,raw+"\n")
 j={"state":"prepared","customer_enabled":run(["systemctl","is-enabled",C],check=False),"customer_active":True,"owner_active":True}
 status(journal,j)
 try:
  run(["systemctl","stop",C],timeout=45);req(not active(C) and not port(18859),"customer meter still active");identity()
  j["state"]="fenced";status(journal,j);print("BY_DE_CUSTOMER_FENCED_OWNER_PRESERVED")
 except BaseException:
  run(["systemctl","start",C],timeout=45);j["state"]="rolled_back";status(journal,j);dsn.unlink(missing_ok=True);raise
def install_proxy():
 req(not (UNITDIR/S).exists() and not (UNITDIR/P).exists() and not port(18865) and port(55433)==["127.0.0.1:55433"],"proxy collision or FRP final DB unavailable")
 b=Path("/usr/lib/systemd/systemd-socket-proxyd");req(b.is_file() and os.access(b,os.X_OK),"official socket-proxyd missing")
 write(UNITDIR/S,SOCKET,0o644);write(UNITDIR/P,SERVICE,0o644)
 run(["systemd-analyze","verify",str(UNITDIR/S),str(UNITDIR/P)],timeout=30)
 run(["systemctl","daemon-reload"]);run(["systemctl","start",S]);req(active(S) and port(18865)==["127.0.0.1:18865"],"wrong loopback bind")
def stop_proxy():
 for n,data in ((S,SOCKET),(P,SERVICE)):
  p=UNITDIR/n
  if p.exists():req(p.read_text()==data,"proxy config drift")
 if (UNITDIR/S).exists():run(["systemctl","stop",S]);run(["systemctl","stop",P],check=False)
 for n in (S,P):
  p=UNITDIR/n
  if p.exists():p.unlink()
 run(["systemctl","daemon-reload"])
def repoint(journal,dsn):
 j=protected(journal);req(j["state"]=="fenced" and not active(C) and not port(18859),"customer not held")
 req(dsn.is_file() and dsn.stat().st_uid==0 and not dsn.stat().st_mode&0o077,"protected meter credential missing")
 try:
  install_proxy();role_check(dsn.read_text());j["state"]="proxy_verified";status(journal,j)
 except BaseException:
  stop_proxy();raise
 print("BY_DE_METER_PROXY_AND_ROLE_READONLY_PASS;CUSTOMER_STILL_FENCED")
def enable_customer(journal,dsn):
 j=protected(journal);req(j["state"]=="proxy_verified" and active(S) and port(18865)==["127.0.0.1:18865"] and not active(C),"proxy not verified")
 role_check(dsn.read_text());j["state"]="customer_may_write";status(journal,j)
 run(["systemctl","start",C],timeout=45);req(active(C) and bool(port(18859)),"customer not ready");identity()
 run(["systemctl","enable",S]);dsn.unlink(missing_ok=True)
 j["state"]="customer_active";status(journal,j);print("BY_DE_CUSTOMER_ACTIVE_OWNER_PRESERVED")
def verify_enable(journal,dsn):
 j=protected(journal);req(j["state"]=="customer_may_write" and active(C) and bool(port(18859)) and active(S) and port(18865)==["127.0.0.1:18865"],"customer actual ready state mismatch")
 req((UNITDIR/S).read_text()==SOCKET and (UNITDIR/P).read_text()==SERVICE,"proxy identity drift")
 identity();role_check(CRED.read_text())
 run(["systemctl","enable",S]);req(run(["systemctl","is-enabled",S],check=False)=="enabled","socket restart persistence failed")
 dsn.unlink(missing_ok=True);j["state"]="customer_active";status(journal,j)
 print("BY_DE_CUSTOMER_ACTIVE_OWNER_PRESERVED;PROXY_PERSISTED;TEMP_CREDENTIAL_REMOVED")
def rollback(journal,dsn):
 j=protected(journal);req(j["state"] in ("fenced","proxy_verified") and not active(C),"possible new writes; refuse rollback")
 stop_proxy();req(port(18865)==["127.0.0.1:18865"],"old reverse must first reconnect")
 role_check(dsn.read_text());run(["systemctl","start",C],timeout=45);req(active(C) and bool(port(18859)),"old customer not ready");identity()
 j["state"]="rolled_back";status(journal,j);dsn.unlink(missing_ok=True);print("BY_DE_OLD_CUSTOMER_RESTORED")
def selftest():
 raw="postgresql://mnebyvpn_by_de_dns_node:fixture@127.0.0.1:18865/mnebyvpn_stage";assert validate_dsn(raw)==raw
 for r in (raw.replace("18865","55433"),raw.replace("127.0.0.1","89.125.90.101")):
  try:validate_dsn(r)
  except RuntimeError:continue
  raise AssertionError("unsafe accepted")
 assert "ListenStream=127.0.0.1:18865" in SOCKET and "127.0.0.1:55433" in SERVICE
 print("BY_DE_METER_HELD_FIXTURE_PASS")
def main():
 p=argparse.ArgumentParser();p.add_argument("--mode",choices=("selftest","preflight","fence","repoint","enable","verify-enable","rollback","hold-proxy"),required=True);p.add_argument("--gate",type=Path);a=p.parse_args()
 if a.mode=="selftest":return selftest()
 os.umask(0o077);req(os.geteuid()==0,"root required");identity()
 if a.mode=="preflight":
  req(active(C) and bool(port(18859)) and port(18865)==["127.0.0.1:18865"],"source BY not ready")
  req(Path("/usr/lib/systemd/systemd-socket-proxyd").is_file(),"official socket-proxyd missing")
  role_check(CRED.read_text());print("BY_DE_PREFLIGHT_ROLE_READONLY_PASS;OWNER_AND_CUSTOMER_UNCHANGED");return
 g=protected(a.gate);validate(g,a.mode,dt.datetime.now(dt.timezone.utc))
 ROOT.mkdir(mode=0o700,exist_ok=True);req(ROOT.is_dir() and not ROOT.is_symlink() and ROOT.stat().st_uid==0 and stat.S_IMODE(ROOT.stat().st_mode)==0o700,"unsafe state root")
 with (ROOT/"lock").open("a") as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  j=ROOT/(g["operation_id"]+".json");dsn=ROOT/(g["operation_id"]+".dsn")
  if a.mode=="hold-proxy":
   req(g["target_never_accepted_writes"] is True and protected(j)["state"]=="proxy_verified" and not active(C),"possible new writes")
   stop_proxy();print("BY_DE_NEW_PROXY_STOPPED_CUSTOMER_FENCED")
  else:{"fence":fence,"repoint":repoint,"enable":enable_customer,"verify-enable":verify_enable,"rollback":rollback}[a.mode](j,dsn)
if __name__=="__main__":
 try:main()
 except Exception as e:print("BY_DE_METER_BLOCKED:"+(str(e) if isinstance(e,RuntimeError) else type(e).__name__),file=sys.stderr);sys.exit(2)

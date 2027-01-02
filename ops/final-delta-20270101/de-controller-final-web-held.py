#!/usr/bin/env python3
"""DE-only final role proof and held web activation; callbacks remain fenced until separate reviewed gate."""
import argparse,ctypes,datetime as dt,fcntl,hashlib,json,os,pathlib,re,shlex,stat,subprocess,sys,time,urllib.parse,urllib.request,urllib.error
from pathlib import Path
D=Path("/root/mneby-de-callback-fence-held-20270102")
ENV=Path("/opt/mnebyvpn-web-relocated/private/web.env")
UNIT=Path("/etc/systemd/system/mnebyvpn-web-relocated.service")
WEB=UNIT.name;OLD="mnebyvpn-web-relocated-tunnel.service";FINAL="mneby-controller-frp-de-final.service"
ENV_SHA="11835c8d7d1d1a7576ea7440930742fa3fb0b951be8e528d78ceda59eb3bce97"
UNIT_SHA="5461e3fcc8c0129ca469b480ecb23f6d89c13011676ebadd5d084fc73b4131c4"
FINAL_SHA="21a8764c7ab1332f6ec23c9b623d45baf324510571cd2601a9ff64f4126c739d"
FLAGS={"WEB_FI_AWG_MATERIAL_ENABLED":"no","WEB_FI_AWG_REGISTRATION_ENABLED":"no","WEB_FI_AWG_IN_SUBSCRIPTION_ENABLED":"no"}
ROLES={"DATABASE_URL":("mnebyvpn_public","mnebyvpn_public"),"VPN_SUBSCRIPTION_DATABASE_URL":("mnebyvpn_sub_ro","mnebyvpn_stage"),"WEB_AUTH_DATABASE_URL":("mnebyvpn_site_auth","mnebyvpn_stage"),"WEB_BILLING_DATABASE_URL":("mnebyvpn_site_pay","mnebyvpn_stage")}
KEEP=("WEB_DE_REALITY_IN_SUBSCRIPTION_ENABLED","WEB_DE_XHTTP_IN_SUBSCRIPTION_ENABLED","MNEBYDNS_BY_CUSTOMER_ISSUANCE_ENABLED")
PROOF=D/"DE-FINAL-ROLE-PROOF.json";MARK=D/"DE-WEB-WRITERS-POSSIBLY-STARTED"
DROP=UNIT.with_name(UNIT.name+".d")/"80-mneby-de-only-hold.conf"
OVER=Path("/etc/mnebyvpn-de-only/web-fi-hold.env")
def req(x,m):
 if not x:raise RuntimeError(m)
def sh(*a,timeout=30,check=True):
 p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout)
 if check and p.returncode:raise RuntimeError("exact command failed")
 return p.stdout.strip()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def safe(p,mode=None):
 s=p.lstat();req(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not p.is_symlink() and s.st_size<128*1024,"unsafe protected file")
 if mode is not None:req(stat.S_IMODE(s.st_mode)==mode,"wrong protected mode")
 return p
def active(n):return sh("systemctl","is-active",n,check=False)=="active"
def port(n):return [x.split()[3] for x in sh("ss","-H","-ltn","sport = :"+str(n)).splitlines() if len(x.split())>=5]
def identity():
 a=json.loads(sh("ip","-j","-4","addr","show"));req(any(i.get("local")=="89.125.90.101" for x in a for i in x.get("addr_info",[])),"wrong DE host")
 req(D.is_dir() and not D.is_symlink() and D.stat().st_uid==0 and (D/"FENCE_ACTIVE").is_file(),"callback fence absent")
 req(sha(safe(ENV,0o600))==ENV_SHA and sha(safe(UNIT,0o644))==UNIT_SHA,"original DE runtime changed")
 req(active(FINAL) and not active(OLD) and sha(safe(UNIT.with_name(FINAL),0o644))==FINAL_SHA,"final visitor not exact")
 req(all(port(n)==["127.0.0.1:"+str(n)] for n in (55433,8793,8794)),"private listener mismatch")
 pid=sh("systemctl","show",FINAL,"-p","MainPID","--value");req(pid.isdigit() and int(pid)>0,"final visitor PID missing")
 req(all("pid="+pid+"," in sh("ss","-H","-ltnp","sport = :"+str(n)) for n in (55433,8793,8794)),"private listener owner not final visitor")
 for name,expected in (("mnebyvpn-telegram-8443.conf","4b4c7abb4387093b6a905086c411f058266179e6fff0c5035b933f70a2d9710e"),("mnebyvpn-relocated.conf","e0f3affc7277bc0b943aaffb89527f5dbac21367c6a5584caac262ae8eb6c49b")):
  req(sha(safe(Path("/etc/nginx/sites-available")/name))==expected,"callback held config drift")
def parse_env():
 out={}
 keys=set(ROLES)|set(FLAGS)|set(KEEP)
 for row in ENV.read_text().splitlines():
  k,sep,val=row.partition("=");k=k.strip()
  if k not in keys:continue
  req(sep and k not in out,"duplicate or invalid source env key")
  val=val.strip()
  if val.startswith(('"',"'")):
   z=shlex.split(val);req(len(z)==1,"unsafe quoted source env");val=z[0]
  req(val and not any(c in val for c in ("\r","\n","\0")),"unsafe protected source value")
  out[k]=val
 req(set(out)==keys,"exact DE source env keys missing")
 return out
def validate_dsn(v,role,db):
 u=urllib.parse.urlsplit(v)
 req(u.scheme in ("postgres","postgresql") and u.hostname=="127.0.0.1" and u.port==55433 and urllib.parse.unquote(u.username or "")==role and u.path=="/"+db and bool(u.password),"DE DSN identity mismatch")
 return v
def role_check(v,role,db):
 lib=ctypes.CDLL("libpq.so.5")
 for name,args,ret in [("PQconnectdb",[ctypes.c_char_p],ctypes.c_void_p),("PQstatus",[ctypes.c_void_p],ctypes.c_int),("PQexec",[ctypes.c_void_p,ctypes.c_char_p],ctypes.c_void_p),("PQresultStatus",[ctypes.c_void_p],ctypes.c_int),("PQgetvalue",[ctypes.c_void_p,ctypes.c_int,ctypes.c_int],ctypes.c_char_p),("PQclear",[ctypes.c_void_p],None),("PQfinish",[ctypes.c_void_p],None)]:
  f=getattr(lib,name);f.argtypes=args;f.restype=ret
 os.environ["PGCONNECT_TIMEOUT"]="5";c=lib.PQconnectdb(validate_dsn(v,role,db).encode())
 try:
  req(bool(c) and lib.PQstatus(c)==0,"DE exact role authentication failed:"+role)
  sql=f"SELECT current_user='{role}' AND current_database()='{db}' AND current_setting('transaction_read_only')='on'"
  if db=="mnebyvpn_stage":sql+=" AND to_regclass('public.vpn_xray_replacement_applied_snapshots') IS NOT NULL"
  for query,expected in [(b"BEGIN READ ONLY",None),(sql.encode(),b"t"),(b"ROLLBACK",None)]:
   q=lib.PQexec(c,query)
   try:req(bool(q) and lib.PQresultStatus(q)==(2 if expected else 1) and (expected is None or lib.PQgetvalue(q,0,0)==expected),"DE exact new database readonly proof failed:"+role)
   finally:
    if q:lib.PQclear(q)
 finally:
  if c:lib.PQfinish(c)
def write(p,s,mode):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 with os.fdopen(fd,"w") as f:f.write(s);f.flush();os.fsync(f.fileno())
def validate(g,mode,now):
 fields={"schema_version","source","mode","approved_at","operator_approved","old_writers_fenced","target_actual_restore_verified","final_visitor_verified","target_authority_verified","final_manifest_sha256","owner_authorized_writers","role_proof_sha256"}
 req(set(g)==fields and g["schema_version"]==1 and g["source"]=="de89" and g["mode"]==mode and all(g[k] is True for k in ("operator_approved","old_writers_fenced","target_actual_restore_verified","final_visitor_verified","target_authority_verified")),"wrong approval")
 req(re.fullmatch("[a-f0-9]{64}",g["final_manifest_sha256"]) and -30<=(now-dt.datetime.fromisoformat(g["approved_at"].replace("Z","+00:00"))).total_seconds()<=900,"stale/invalid approval")
 if mode=="proof":req(g["owner_authorized_writers"] is False and g["role_proof_sha256"] is None,"proof must not start writes")
 if mode=="start-held":req(g["owner_authorized_writers"] is True and re.fullmatch("[a-f0-9]{64}",g["role_proof_sha256"]),"explicit writer approval needed")
def proof(g):
 req(not active(WEB) and not port(8792) and not PROOF.exists() and not MARK.exists(),"old web or stale role proof")
 env=parse_env()
 for k,(r,d) in ROLES.items():role_check(env[k],r,d)
 obj={"de_final_role_readonly_verified":True,"roles":sorted(r for r,d in ROLES.values()),"new_stage_migration0175_verified":True,"final_manifest_sha256":g["final_manifest_sha256"],"old_web_still_fenced":True,"env_sha256":ENV_SHA}
 write(PROOF,json.dumps(obj,sort_keys=True)+"\n",0o600);print(json.dumps({**obj,"role_proof_sha256":sha(PROOF)},sort_keys=True))
def healthy():
 for _ in range(30):
  try:
   with urllib.request.urlopen("http://127.0.0.1:8792/healthz",timeout=3) as r:
    if r.status==200:return
  except Exception:pass
  time.sleep(1)
 raise RuntimeError("DE web health failed")
def start(g):
 req(not active(WEB) and not port(8792) and not MARK.exists() and sha(safe(PROOF,0o600))==g["role_proof_sha256"],"proof mismatch or writer already attempted")
 q=json.loads(PROOF.read_text());req(q["final_manifest_sha256"]==g["final_manifest_sha256"] and q["old_web_still_fenced"] is True,"wrong final manifest")
 req(not DROP.is_symlink() and not OVER.is_symlink() and DROP.exists()==OVER.exists(),"partial or symlink DE overlay")
 node=Path("/usr/local/bin/node");req(node.is_file() and not node.is_symlink() and node.stat().st_uid==0 and stat.S_IMODE(node.stat().st_mode)==0o755 and node.stat().st_size==121509208 and sha(node)=="8142d37c6f2f372ef040419e7a111a6baf17df89f8078d02447d6c639ae20c1d","official Node executable mismatch")
 env=parse_env()
 for k,(r,d) in ROLES.items():role_check(env[k],r,d)
 OVER.parent.mkdir(mode=0o700,exist_ok=True);req(not OVER.parent.is_symlink() and OVER.parent.stat().st_uid==0,"unsafe overlay parent")
 DROP.parent.mkdir(mode=0o755,exist_ok=True);req(not DROP.parent.is_symlink() and DROP.parent.stat().st_uid==0,"unsafe drop-in parent")
 expected_env="".join(k+"="+v+"\n" for k,v in sorted(FLAGS.items()))
 expected_drop="[Service]\nEnvironmentFile="+str(OVER)+"\n"
 if OVER.exists():
  req(safe(OVER,0o600).read_text()==expected_env and safe(DROP).read_text()==expected_drop and stat.S_IMODE(DROP.stat().st_mode) in (0o600,0o644),"existing DE overlay drift")
 else:
  write(OVER,expected_env,0o600);write(DROP,expected_drop,0o644)
 sh("systemctl","daemon-reload");sh("systemd-analyze","verify",str(UNIT))
 write(MARK,"DE WEB MAY ACCEPT NEW WRITES; NEVER RESTART OLD SOURCE WITHOUT RECONCILIATION\n",0o600)
 try:
  sh("systemctl","start",WEB,timeout=45);healthy()
  req(active(WEB) and port(8792)==["127.0.0.1:8792"],"DE web not exact loopback")
  pid=int(sh("systemctl","show",WEB,"-p","MainPID","--value"));req(pid>0,"DE web missing pid")
  proc=dict(x.split(b"=",1) for x in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") if b"=" in x)
  req(all(proc.get(k.encode())==v.encode() for k,v in FLAGS.items()) and all(proc.get(k.encode())==env[k].encode() for k in KEEP),"DE-only runtime environment mismatch")
  identity()
  for path in ("/sub/"+"A"*43,"/awg/setup"):
   try:
    urllib.request.urlopen("http://127.0.0.1:8792"+path,timeout=5)
    raise RuntimeError("DE unknown subscription or FI setup unexpectedly accepted")
   except urllib.error.HTTPError as e: req(e.code==404,"DE negative route not 404")
  print("DE_WEB_ACTIVE_FI_HELD_DE_FLAGS_PRESERVED_CALLBACKS_STILL_FENCED;UNKNOWN_SUB404;FI_SETUP404")
 except BaseException:
  sh("systemctl","stop",WEB,check=False);print("DE_WEB_START_FAILED_STOPPED_POSSIBLE_NEW_WRITES_RECONCILE",flush=True);raise
def selftest():
 assert validate_dsn("postgresql://mnebyvpn_sub_ro:fixture@127.0.0.1:55433/mnebyvpn_stage","mnebyvpn_sub_ro","mnebyvpn_stage")
 try:validate_dsn("postgresql://mnebyvpn_sub_ro:fixture@89.125.90.101:55433/mnebyvpn_stage","mnebyvpn_sub_ro","mnebyvpn_stage")
 except RuntimeError:pass
 else:raise AssertionError("public DB accepted")
 assert set(FLAGS.values())=={"no"} and len(ROLES)==4
 print("DE_FINAL_WEB_OFFLINE_FIXTURE_PASS")
def main():
 p=argparse.ArgumentParser();p.add_argument("--mode",choices=("selftest","proof","start-held"),required=True);p.add_argument("--gate",type=Path);a=p.parse_args()
 if a.mode=="selftest":return selftest()
 os.umask(0o077);req(os.geteuid()==0,"root only");identity();g=json.loads(safe(a.gate,0o600).read_text());validate(g,a.mode,dt.datetime.now(dt.timezone.utc))
 with (D/"DE-FINAL-WEB-LOCK").open("a") as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  {"proof":proof,"start-held":start}[a.mode](g)
if __name__=="__main__":
 try:main()
 except Exception as e:print("DE_FINAL_WEB_BLOCKED:"+(str(e) if isinstance(e,RuntimeError) else type(e).__name__),file=sys.stderr);sys.exit(2)

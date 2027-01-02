#!/usr/bin/env python3
"""Exact RU188 controller writer freeze; no unrelated services, no automatic restart after capture."""
import argparse,datetime as dt,fcntl,hashlib,json,os,re,stat,subprocess,sys,time,uuid
from pathlib import Path
import importlib.util
spec=importlib.util.spec_from_file_location("final",Path(__file__).with_name("mneby-controller-scoped-final.py"))
final=importlib.util.module_from_spec(spec);spec.loader.exec_module(final)
UNITS=sorted(final.UNITS);CONTAINERS=sorted(final.DOCKER);DB=final.C
ROOT=Path("/var/lib/mneby-controller-final-freeze")
def req(x,m):
 if not x:raise RuntimeError(m)
def run(a,timeout=30,check=True):
 p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout)
 if check and p.returncode:raise RuntimeError("command failed:"+a[0]+":"+a[1])
 return p.stdout.strip()
def atomic(p,obj):
 q=p.with_suffix(".tmp")
 with q.open("x") as f:json.dump(obj,f,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
 os.replace(q,p)
 d=os.open(p.parent,os.O_DIRECTORY);os.fsync(d);os.close(d)
def read(p):
 x=p.lstat();req(stat.S_ISREG(x.st_mode) and x.st_uid==0 and x.st_mode&0o077==0 and x.st_size<65536,"unsafe state")
 return json.loads(p.read_text())
def validate(g,mode,now):
 fields={"schema_version","source","scope","operation_id","approved_at","operator_approved","target_ready","de_callback_fenced","no_dual_writers","expected_systemd","expected_docker"}
 if mode=="rollback":fields|={"target_never_accepted_writes","freeze_journal_sha256"}
 req(set(g)==fields and g["schema_version"]==1 and g["source"]=="ru188" and g["scope"]=="mneby-controller-only","wrong gate")
 req(str(uuid.UUID(g["operation_id"]))==g["operation_id"],"bad operation")
 req(all(g[k] is True for k in ("operator_approved","target_ready","de_callback_fenced","no_dual_writers")),"approval required")
 req(g["expected_systemd"]==UNITS and g["expected_docker"]==CONTAINERS,"wrong identities")
 req(-30<=(now-final.old.parse_time(g["approved_at"])).total_seconds()<=900,"stale gate")
 if mode=="rollback":req(g["target_never_accepted_writes"] is True and re.fullmatch("[0-9a-f]{64}",g["freeze_journal_sha256"]),"rollback fence required")
def unit(name):
 out=run(["systemctl","show","--property=LoadState,ActiveState,UnitFileState,FragmentPath",name])
 d=dict(x.split("=",1) for x in out.splitlines());req(set(d)=={"LoadState","ActiveState","UnitFileState","FragmentPath"} and d["LoadState"]=="loaded" and d["FragmentPath"].startswith(("/etc/systemd/system/","/usr/lib/systemd/system/","/lib/systemd/system/")),"unexpected unit identity")
 req(d["ActiveState"] in ("active","inactive","failed"),"transitioning unit")
 return d
def container(name):
 q=run(["docker","inspect","--format",'{"Name":{{json .Name}},"Id":{{json .Id}},"State":{"Paused":{{json .State.Paused}},"Restarting":{{json .State.Restarting}},"Running":{{json .State.Running}}},"HostConfig":{"RestartPolicy":{{json .HostConfig.RestartPolicy}}}}',name]);x=json.loads(q)
 req(x["Name"]=="/"+name and re.fullmatch("[0-9a-f]{64}",x["Id"]) and not x["State"]["Paused"] and not x["State"]["Restarting"],"wrong/transitioning container")
 p=x["HostConfig"]["RestartPolicy"];req(p["Name"] in ("no","always","unless-stopped","on-failure") and type(p["MaximumRetryCount"]) is int and p["MaximumRetryCount"]>=0,"invalid restart policy")
 return {"id":x["Id"],"running":x["State"]["Running"],"restart":p}
def inspect():
 req(run(["docker","inspect","--format","{{.State.Running}}",DB])=="true","PG not running")
 return {"units":{u:unit(u) for u in UNITS},"docker":{c:container(c) for c in CONTAINERS}}
def sessions():
 return int(final.sql("postgres","SELECT count(*) FROM pg_stat_activity WHERE datname IN ('mnebyvpn_public','mnebyvpn_stage') AND backend_type='client backend' AND pid<>pg_backend_pid()"))
def restore(j):
 for c,x in j["pre"]["docker"].items():
  cur=container(c);req(cur["id"]==x["id"],"container identity drift; manual recovery")
  p=x["restart"];policy=p["Name"]+((":"+str(p["MaximumRetryCount"])) if p["Name"]=="on-failure" and p["MaximumRetryCount"] else "")
  run(["docker","update","--restart="+policy,c])
  if x["running"] and not cur["running"]:run(["docker","start",c],timeout=45)
  if not x["running"] and cur["running"]:run(["docker","stop","--time","20",c],timeout=40)
 for u,x in j["pre"]["units"].items():
  cur=unit(u);req(cur["FragmentPath"]==x["FragmentPath"] and cur["UnitFileState"]==x["UnitFileState"],"unit identity/state drift")
  if x["ActiveState"]=="active" and cur["ActiveState"]!="active":run(["systemctl","start",u],timeout=45)
  if x["ActiveState"]!="active" and cur["ActiveState"]=="active":run(["systemctl","stop",u],timeout=45)
 observed=inspect()
 for c,x in j["pre"]["docker"].items():req(observed["docker"][c]==x,"container rollback mismatch")
 for u,x in j["pre"]["units"].items():req((observed["units"][u]["ActiveState"]=="active")==(x["ActiveState"]=="active") and observed["units"][u]["UnitFileState"]==x["UnitFileState"],"unit rollback mismatch")
def freeze(g,p):
 req(not p.exists(),"operation already exists")
 j={"status":"prepared","operation_id":g["operation_id"],"pre":inspect(),"target_never_accepted_writes":True}
 atomic(p,j)
 try:
  # Stop scheduler/worker units before containers; restart policy held before stop.
  for u in UNITS:
   if j["pre"]["units"][u]["ActiveState"]=="active":run(["systemctl","stop",u],timeout=45)
  for c in CONTAINERS:
   cur=container(c);req(cur["id"]==j["pre"]["docker"][c]["id"],"container identity drift")
   run(["docker","update","--restart=no",c])
   if cur["running"]:run(["docker","stop","--time","20",c],timeout=40)
  current=inspect()
  req(all(x["ActiveState"] in ("inactive","failed") for x in current["units"].values()),"active unit remains")
  req(all(not x["running"] and x["restart"]["Name"]=="no" and x["id"]==j["pre"]["docker"][c]["id"] for c,x in current["docker"].items()),"active container remains")
  for _ in range(12):
   if sessions()==0:break
   time.sleep(5)
  else:raise RuntimeError("remaining DB client sessions")
  time.sleep(2);req(sessions()==0,"DB sessions returned")
  current=inspect();req(all(x["ActiveState"] in ("inactive","failed") for x in current["units"].values()) and all(not x["running"] and x["restart"]["Name"]=="no" for x in current["docker"].values()),"writer returned")
  j.update(status="frozen",verified_at=dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00","Z"),post=current)
  atomic(p,j)
 except BaseException:
  try:
   restore(j);j.update(status="rolled_back");atomic(p,j);print("MNEBY_SOURCE_FREEZE_FAILED_ROLLED_BACK",flush=True)
  except BaseException:
   j.update(status="rollback_unverified");atomic(p,j);print("MNEBY_SOURCE_FREEZE_FAILED_ROLLBACK_UNVERIFIED",flush=True)
  raise
 print(json.dumps({"source_frozen":True,"operation_id":g["operation_id"],"quiesced_at":j["verified_at"],"journal_sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"systemd_stopped":len(UNITS),"docker_stopped":len(CONTAINERS),"pg_client_sessions":0}),flush=True)
def selftest():
 now=dt.datetime.now(dt.timezone.utc)
 g=dict(schema_version=1,source="ru188",scope="mneby-controller-only",operation_id="224ef892-2392-411b-a4f7-3a31d232fd4d",approved_at=now.isoformat().replace("+00:00","Z"),operator_approved=True,target_ready=True,de_callback_fenced=True,no_dual_writers=True,expected_systemd=UNITS,expected_docker=CONTAINERS)
 validate(g,"freeze",now)
 for field,value in (("de_callback_fenced",False),("expected_docker",CONTAINERS+["other"]),("expected_systemd",[]),("approved_at","2020-01-01T00:00:00Z")):
  try:validate(dict(g,**{field:value}),"freeze",now)
  except RuntimeError:continue
  raise AssertionError("unsafe gate accepted")
 try:validate(dict(g,target_never_accepted_writes=False,freeze_journal_sha256="a"*64),"rollback",now)
 except RuntimeError:pass
 else:raise AssertionError("unsafe rollback accepted")
 print("MNEBY_SOURCE_FREEZE_GATE_FIXTURE_PASS")
def main():
 p=argparse.ArgumentParser();p.add_argument("--mode",choices=("freeze","rollback","selftest"),required=True);p.add_argument("--gate",type=Path);a=p.parse_args()
 if a.mode=="selftest":return selftest()
 os.umask(0o077);req(os.geteuid()==0,"root only");final.old.target_check("ru188")
 g=read(a.gate);validate(g,a.mode,dt.datetime.now(dt.timezone.utc))
 ROOT.mkdir(mode=0o700,exist_ok=True);req(ROOT.is_dir() and not ROOT.is_symlink() and ROOT.stat().st_uid==0 and stat.S_IMODE(ROOT.stat().st_mode)==0o700,"unsafe journal root")
 with (ROOT/"lock").open("a") as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  journal=ROOT/(g["operation_id"]+".json")
  if a.mode=="freeze":freeze(g,journal)
  else:
   j=read(journal);req(j["status"]=="frozen" and hashlib.sha256(journal.read_bytes()).hexdigest()==g["freeze_journal_sha256"],"wrong frozen journal")
   restore(j);j.update(status="rolled_back");atomic(journal,j);print("MNEBY_SOURCE_ROLLBACK_VERIFIED")
if __name__=="__main__":
 try:main()
 except Exception as e:print("MNEBY_SOURCE_FREEZE_BLOCKED:"+type(e).__name__,file=sys.stderr);sys.exit(2)

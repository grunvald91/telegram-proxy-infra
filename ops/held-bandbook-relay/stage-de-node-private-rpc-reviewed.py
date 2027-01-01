#!/usr/bin/env python3
"""Explicit root-gated DE native agent extension. Default preflight only.
No old install script, no key rotation. Restart touches only exact agent cgroup.
Real writer authority file remains absent; new listener inspect-only."""
import argparse,hashlib,hmac,json,os,pathlib,re,secrets,stat,subprocess,sys,time,urllib.request,urllib.error,uuid
from pathlib import Path
UNIT="mnebyvpn-vpn-provisioner.service"
SOURCE=Path("/opt/mnebyvpn/vpn-provisioner.py")
BASELINE="b60ed333993b6fa49b43633ab5f8420b0bd02bc0c0ce76782762ffaf511f971e"
PATCH="19e72a680983513afaaf3c3bb0b93cea8cd0897ba5b3dd9f4da4d7e346de3cee"
D=Path("/root/mneby-de-node-private-rpc-held-20270101")
DROP=Path("/etc/systemd/system/mnebyvpn-vpn-provisioner.service.d/90-planeta-private-rpc.conf")
GATE=Path("/etc/mnebyvpn/planeta-private-rpc-apply-approved.json")
STATE=Path("/var/lib/mnebyvpn-vpn/state.json")
KEY=Path("/etc/mnebyvpn/provisioner.key")
def req(x,m):
 if not x:raise RuntimeError(m)
def run(a):return subprocess.check_output(a,stderr=subprocess.DEVNULL,timeout=45)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def safe(p,root=True):
 s=p.lstat();req(stat.S_ISREG(s.st_mode) and not p.is_symlink() and (s.st_uid==0 if root else True) and not s.st_mode&0o022,"unsafe exact file");return s
def healthy(port,host):
 try:
  with urllib.request.urlopen("http://"+host+":"+str(port)+"/healthz",timeout=3) as r:return r.status==200 and json.load(r).get("healthy") is True
 except Exception:return False
def wait_health(private):
 for _ in range(25):
  if healthy(18944,"10.66.77.1") and (not private or healthy(28945,"127.0.0.1")):return
  time.sleep(2)
 raise RuntimeError("agent health timeout")
def preflight(patch):
 req(os.geteuid()==0,"root only")
 s=safe(SOURCE);req(sha(SOURCE)==BASELINE,"live source differs")
 req(sha(patch)==PATCH,"wrong reviewed patch")
 req(not DROP.exists() and not GATE.exists(),"existing dropin/gate collision")
 req(run(["systemctl","is-active",UNIT]).strip()==b"active","old agent inactive")
 req(run(["systemctl","show",UNIT,"--property=KillMode","--value"]).strip()==b"control-group","unexpected service cgroup")
 req(not run(["ss","-H","-ltn","sport = :28945"]).strip(),"private port collision")
 for p in (STATE,KEY):
  v=safe(p);req(not v.st_mode&0o077,"unsafe protected state/key")
 req(healthy(18944,"10.66.77.1"),"old WG health missing")
 return {"preflight":"PASS","old_health":True,"private_port":28945,"listener_activation":False,"state_key_permissions":True,"agent_restart_disrupts_child":True}
def atomic(p,data,mode,uid=0,gid=0):
 t=p.with_name("."+p.name+".mneby-held-tmp")
 req(not t.exists(),"temp collision")
 fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
 with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
 os.chown(t,uid,gid);os.chmod(t,mode);os.replace(t,p)
def post(body,key,sign=True):
 raw=json.dumps(body,separators=(",",":")).encode()
 sig=hmac.new(key,raw,hashlib.sha256).hexdigest() if sign else "0"*64
 r=urllib.request.Request("http://127.0.0.1:28945/v1/provision",data=raw,headers={"Content-Type":"application/json","X-Mnebyvpn-Signature":sig},method="POST")
 try:
  with urllib.request.urlopen(r,timeout=4) as q:return q.status,json.load(q)
 except urllib.error.HTTPError as e:return e.code,json.load(e)
def synthetic_readonly_proof():
 # Unknown UUID generated locally and checked absent. Never returns actual
 # customer profile or creates grant; apply tests only with authority gate absent.
 j=json.loads(STATE.read_text());req(isinstance(j,dict),"bad state")
 id_=str(uuid.uuid4());req(id_ not in j and not GATE.exists(),"fixture/gate collision")
 key=bytes.fromhex(KEY.read_text().strip());req(len(key)==32,"bad continuity key")
 body={"op":"inspect","id":id_,"ts":int(time.time())}
 req(post(body,key,False)[0]==401,"unauth unexpectedly accepted")
 req(post(body,key)==(200,{"revision":0,"enabled":False,"expiresAt":None}),"signed synthetic inspect mismatch")
 req(post({"op":"apply","id":id_,"revision":1,"enabled":False,"ts":int(time.time())},key)[0]==503,"held apply not denied")
 req(id_ not in json.loads(STATE.read_text()),"synthetic mutated state")
def rollback(restart_required=True):
 req(not GATE.exists(),"new writer authority gate active; separate reconciliation required")
 req((D/"original.py").is_file() and sha(D/"original.py")==BASELINE,"missing exact backup")
 meta=json.loads((D/"original-meta.json").read_text())
 req(sha(SOURCE) in {PATCH,BASELINE},"unexpected live source")
 if DROP.exists():
  req(DROP.read_text()=="[Service]\nEnvironment=MNEBYVPN_PLANETA_RPC_LISTENER=yes\n","unexpected drop-in")
  DROP.unlink()
 atomic(SOURCE,(D/"original.py").read_bytes(),meta["mode"],meta["uid"],meta["gid"])
 run(["systemctl","daemon-reload"])
 if restart_required:run(["systemctl","restart",UNIT])
 wait_health(False)
 req(sha(SOURCE)==BASELINE,"rollback source SHA mismatch")
 print("DE_NODE_RPC_ROLLBACK_OLD_HEALTH_PASS",flush=True)
def activate(patch,approval):
 req(preflight(patch)["preflight"]=="PASS","preflight")
 a=json.loads(approval.read_text())
 req(a=={"schemaVersion":1,"action":"install-inspect-only-private-listener","reviewedPatchSha256":PATCH,"originalSourceSha256":BASELINE,"operatorApproved":True,"briefXrayReconnectAccepted":True,"writerAuthorityHeld":True},"invalid explicit approval")
 req(safe(approval).st_mode&0o077==0,"unsafe approval")
 req(not D.exists(),"held backup dir collision");D.mkdir(mode=0o700)
 s=SOURCE.stat()
 (D/"original.py").write_bytes(SOURCE.read_bytes());(D/"original.py").chmod(0o600)
 (D/"original-meta.json").write_text(json.dumps({"mode":stat.S_IMODE(s.st_mode),"uid":s.st_uid,"gid":s.st_gid}));(D/"original-meta.json").chmod(0o600)
 restart_attempted=False
 try:
  DROP.parent.mkdir(mode=0o755,exist_ok=True)
  atomic(DROP,b"[Service]\nEnvironment=MNEBYVPN_PLANETA_RPC_LISTENER=yes\n",0o644)
  atomic(SOURCE,patch.read_bytes(),stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid)
  req(sha(SOURCE)==PATCH,"patch install mismatch")
  run(["systemctl","daemon-reload"]);restart_attempted=True;run(["systemctl","restart",UNIT]);wait_health(True)
  synthetic_readonly_proof()
  req(not GATE.exists(),"unexpected writer gate")
  print(json.dumps({"install_inspect_only":"PASS","old_wg_health200":True,"new_loopback28945_health200":True,"signed_unknown_inspect200":True,"unauth401":True,"apply_held503":True,"no_synthetic_state_created":True,"writer_authority_held":True}),flush=True)
 except BaseException:
  rollback(restart_required=restart_attempted);raise
def main():
 p=argparse.ArgumentParser();p.add_argument("patch",type=Path);g=p.add_mutually_exclusive_group();g.add_argument("--activate-reviewed",type=Path);g.add_argument("--rollback",action="store_true");a=p.parse_args()
 if a.rollback:rollback()
 elif a.activate_reviewed:activate(a.patch,a.activate_reviewed)
 else:print(json.dumps(preflight(a.patch),sort_keys=True))
if __name__=="__main__":
 try:main()
 except Exception as e:raise SystemExit("DE_NODE_PRIVATE_RPC_BLOCKED:"+type(e).__name__)

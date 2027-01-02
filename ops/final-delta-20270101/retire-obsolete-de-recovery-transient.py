#!/usr/bin/python3
"""Stop exact abandoned transient whose /run script no longer exists."""
import datetime as dt,hashlib,json,os,pathlib,subprocess,sys
U='mnebydns-de89-stable-tcp-recover-4c8bPB0F.service'
P=pathlib.Path('/run/systemd/transient')/U
MISSING=pathlib.Path('/run/mnebydns-de89-stable-tcp.4c8bPB0F/recover.sh')
PIN='993119f5bf6a718fa5a072e81e2651b23bb2d736d9c6dfd1b0b9197fa67334d8'
D=pathlib.Path('/root/mneby-de-obsolete-recovery-retired-20270102')
KEEP=('mnebyvpn-web-relocated.service','mneby-controller-frp-de-final.service','mnebydns-by-de-customer.service','mnebydns-by-dot.service')
def req(x): 
 if not x:raise RuntimeError('guard')
def sh(*a,check=True):
 p=subprocess.run(a,capture_output=True,text=True,timeout=20)
 if check:req(p.returncode==0)
 return p.stdout.strip()
def prop(u,k):return sh('systemctl','show',u,'-p',k,'--value',check=False)
def state():return {u:(prop(u,'ActiveState'),prop(u,'MainPID')) for u in KEEP}
def live(g):
 req(os.geteuid()==0 and not D.exists())
 req(g['approved'] and g['de_node_stable_90s_verified'] and g['unit_sha256']==PIN)
 age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g['approved_at'].replace('Z','+00:00'))).total_seconds();req(0<=age<180)
 req(P.is_file() and not P.is_symlink() and P.stat().st_uid==0 and prop(U,'FragmentPath')==str(P))
 b=P.read_bytes();req(hashlib.sha256(b).hexdigest()==PIN and not MISSING.exists())
 req(prop(U,'Transient')=='yes' and prop(U,'ExecMainStatus')=='127' and int(prop(U,'NRestarts'))>=392555)
 req(all(not prop(U,k) for k in ('RequiredBy','WantedBy','BoundBy','ConsistsOf','Triggers','TriggeredBy')))
 req(sh('systemctl','list-dependencies','--reverse','--plain','--no-legend',U)==U)
 req(not any(U in f.read_text(errors='ignore') for d in ('/etc/systemd/system','/run/systemd/system') for f in pathlib.Path(d).rglob('*.service') if f.is_file() and not f.is_symlink() and f.name!=U))
 before=state();req(all(v[0]=='active' and int(v[1])>0 for v in before.values()))
 D.mkdir(mode=0o700);(D/'original.service').write_bytes(b);os.chmod(D/'original.service',0o600)
 (D/'approval.json').write_text(json.dumps(g));os.chmod(D/'approval.json',0o600)
 sh('systemctl','stop',U);sh('systemctl','reset-failed',U,check=False)
 req(prop(U,'ActiveState') in ('inactive','') and prop(U,'MainPID') in ('0','') and state()==before)
 receipt={'obsolete_transient_stopped':True,'active_services_unchanged':True,'missing_recovery_script':True,'unit_sha256':PIN}
 (D/'SUCCESS.json').write_text(json.dumps(receipt));os.chmod(D/'SUCCESS.json',0o600);print(json.dumps(receipt))
if __name__=='__main__':
 try:live(json.loads(pathlib.Path(sys.argv[1]).read_text()))
 except Exception as e:print('OBSOLETE_TRANSIENT_GUARD_FAILED',type(e).__name__);sys.exit(1)

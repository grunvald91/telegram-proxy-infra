#!/usr/bin/python3
"""Replace the single stale DE web Requires/After dependency with final FRP authority."""
import datetime as dt, hashlib, json, os, pathlib, re, stat, subprocess, sys, tempfile, time
OLD='mnebyvpn-web-relocated-tunnel.service'
NEW='mneby-controller-frp-de-final.service'
WEB='mnebyvpn-web-relocated.service'
UNIT=pathlib.Path('/etc/systemd/system')/WEB
D=pathlib.Path('/root/mneby-de-final-visitor-dependency-fix-20270102')
def req(x,msg):
 if not x:raise RuntimeError(msg)
def sha(x):return hashlib.sha256(x).hexdigest()
def sh(*a,check=True,timeout=20):
 p=subprocess.run(a,text=True,capture_output=True,check=False,timeout=timeout)
 if check:req(p.returncode==0,'command failed: '+a[0]+' '+a[1])
 return p.stdout.strip()
def prop(unit,name):return sh('systemctl','show',unit,'-p',name,'--value')
def active(unit):return sh('systemctl','is-active',unit,check=False)=='active'
def enabled(unit):return sh('systemctl','is-enabled',unit,check=False)=='enabled'
def replace(old):
 out=[];counts={}
 for line in old.splitlines(keepends=True):
  if re.match(rb'^(Requires|After|Wants)=',line):
   key=line.split(b'=',1)[0].decode()
   n=len(re.findall(rb'(?<![^\s=])'+re.escape(OLD.encode())+rb'(?!\S)',line))
   if n:
    req(NEW.encode() not in line.split(), 'duplicate new dependency')
    line=re.sub(rb'(?<![^\s=])'+re.escape(OLD.encode())+rb'(?!\S)',NEW.encode(),line)
    counts[key]=counts.get(key,0)+n
  out.append(line)
 b=b''.join(out)
 req(counts.get('Requires')==1 and counts.get('After')==1,'expected Requires/After drift')
 req(OLD.encode() not in b and old.count(OLD.encode())==sum(counts.values()),'unexpected old reference')
 req(b.count(NEW.encode())==sum(counts.values()),'unexpected new reference')
 req(b.replace(NEW.encode(),OLD.encode())==old,'unexpected bytes changed')
 return b,counts
def atom(path,b,mode,uid,gid):
 fd,n=tempfile.mkstemp(prefix='.mneby-de-unit-',dir=path.parent)
 try:
  os.fchmod(fd,mode);os.fchown(fd,uid,gid)
  with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
  os.replace(n,path)
 finally:
  if os.path.exists(n):os.unlink(n)
def code(host,port,ip,scheme='https'):
 return sh('curl','--noproxy','*','--resolve',f'{host}:{port}:{ip}','--max-time','6','-sS','-o','/dev/null','-w','%{http_code}',f'{scheme}://{host}:{port}/',timeout=8)
def routes():
 req(code('mnebyvpn.site',8792,'127.0.0.1','http')=='200','node route')
 req(code('mnebyvpn.site',18449,'127.0.0.1')=='200','internal TLS route')
 req(code('mnebyvpn.site',443,'127.0.0.1')=='200','public apex local route')
 req(code('www.mnebyvpn.site',443,'127.0.0.1')=='301','www local route')
def selftest():
 src=b'[Unit]\nRequires='+OLD.encode()+b'\nAfter=network-online.target '+OLD.encode()+b'\n[Service]\nExecStart=/bin/true\n'
 out,counts=replace(src);assert counts=={'Requires':1,'After':1}
 assert out.replace(NEW.encode(),OLD.encode())==src
 for s in [src+b'X='+OLD.encode()+b'\n',src.replace(b'After=',b'Other='),src.replace(b'Requires=',b'After=')]:
  try:replace(s)
  except RuntimeError:pass
  else:raise AssertionError('invalid unit accepted')
 print('DE_DEPENDENCY_FIX_FIXTURE_PASS')
def live(g):
 req(os.geteuid()==0 and not D.exists(),'root/one-time guard')
 req(g['approved'] is True and g['old_writers_fenced'] is True and g['new_db_authority'] is True,'approval')
 age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g['approved_at'].replace('Z','+00:00'))).total_seconds();req(0<=age<180,'stale approval')
 req(prop(WEB,'FragmentPath')==str(UNIT) and UNIT.is_file() and not UNIT.is_symlink(),'unit path drift')
 st=UNIT.stat();old=UNIT.read_bytes();req(st.st_uid==0 and st.st_gid==0 and stat.S_IMODE(st.st_mode)==int(g['unit_mode'],8) and sha(old)==g['unit_sha256'],'unit pin drift')
 req(active(NEW) and enabled(NEW),'final visitor not active+enabled')
 for name,expected in ((OLD,g['old_tunnel_unit_sha256']),(NEW,g['final_visitor_unit_sha256'])):
  fp=pathlib.Path(prop(name,'FragmentPath'));req(fp.is_file() and not fp.is_symlink() and sha(fp.read_bytes())==expected,'dependency unit pin drift')
 req(OLD in prop(WEB,'Requires').split() and OLD in prop(WEB,'After').split(),'legacy dependency absent')
 reverse=set(x.strip() for x in sh('systemctl','list-dependencies','--reverse','--plain','--no-legend',OLD).splitlines())
 req(WEB in reverse and reverse <= set(g['old_reverse_dependencies']),'legacy reverse dependency changed')
 req(set(prop(OLD,'RequiredBy').split())=={WEB},'legacy has another required consumer')
 req(g['final_manifest_sha256']=='1067e94df5d66cf79959bb9c4e21d7726367f4a6a6519513f43004992cf73ee7','authority pin')
 # No database credentials, no actual callback or email. Exact private transport port proof.
 for port in (55433,8793,8794):
  rows=sh('ss','-H','-ltn',f'sport = :{port}').splitlines()
  req(len(rows)==1 and ('127.0.0.1:'+str(port)) in rows[0],'private port drift')
 new,counts=replace(old);req(counts==g['replace_counts'],'dependency count drift')
 D.mkdir(mode=0o700);(D/'original.service').write_bytes(old);os.chmod(D/'original.service',0o600)
 (D/'original.sha256').write_text(sha(old)+'\n');os.chmod(D/'original.sha256',0o600)
 (D/'approval.json').write_text(json.dumps(g));os.chmod(D/'approval.json',0o600)
 atom(UNIT,new,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
 try:
  sh('systemd-analyze','verify',str(UNIT),timeout=30)
  sh('systemctl','daemon-reload',timeout=30)
  req(NEW in prop(WEB,'Requires').split() and NEW in prop(WEB,'After').split() and OLD not in prop(WEB,'Requires').split() and OLD not in prop(WEB,'After').split(),'loaded dependencies wrong')
 except Exception:
  atom(UNIT,old,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
  sh('systemctl','daemon-reload',check=False,timeout=30)
  print('DE_DEPENDENCY_PRE_STOP_ROLLBACK',flush=True);raise
 # From here never revive the legacy route/authority. Retain repaired unit on failure.
 try:
  req(active(NEW),'final visitor dropped')
  sh('systemctl','disable','--now',OLD,timeout=45)
  req(not active(OLD) and sh('systemctl','is-enabled',OLD,check=False)=='disabled','legacy tunnel not held')
  sh('systemctl','restart',WEB,timeout=45)
  req(active(WEB) and active(NEW),'new web or visitor inactive')
  pid=prop(WEB,'MainPID');req(pid.isdigit() and int(pid)>0,'node PID absent')
  start=time.monotonic()
  while True:
   req(active(WEB) and prop(WEB,'MainPID')==pid and active(NEW) and not active(OLD),'node lifecycle unstable')
   routes()
   if time.monotonic()-start>=90:break
   time.sleep(5)
  receipt={'dependency_fixed':True,'stable_seconds':round(time.monotonic()-start,1),'old_tunnel_disabled':True,'new_visitor_active':True,'node_pid_stable':True,'local_200_301':True,'unit_sha256':sha(new),'original_sha256':sha(old)}
  (D/'SUCCESS.json').write_text(json.dumps(receipt));os.chmod(D/'SUCCESS.json',0o600);print(json.dumps(receipt),flush=True)
 except Exception:
  print('DE_DEPENDENCY_POST_STOP_FAILURE_RETAINED_NEW_AUTHORITY_NO_LEGACY_RESTART',flush=True);raise
if __name__=='__main__':
 try:
  if sys.argv[1:]==['--selftest']:selftest()
  elif len(sys.argv)==2:live(json.loads(pathlib.Path(sys.argv[1]).read_text()))
  else:raise RuntimeError('mode')
 except Exception as e:
  # Error class only: no command output, credentials or URI in Actions logs.
  print('DE_DEPENDENCY_FIX_FAILED',type(e).__name__,flush=True);sys.exit(1)

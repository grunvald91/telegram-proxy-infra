#!/usr/bin/python3
"""Separate authenticated STCP data route for existing DE Telemt; no public listeners."""
import base64, datetime as dt, hashlib, json, os, pathlib, re, secrets, stat, subprocess, sys, tempfile, time
D=pathlib.Path('/etc/mneby-telemt-data-20270102')
R=pathlib.Path('/run/mneby-telemt-data-key-20270102')
U=pathlib.Path('/etc/systemd/system')
DE='/root/planeta-de-frp-production-held-20270101'
RU='/root/migration-20270101/staging/mneby-replacement-review-20270101/controller-production-held/frp-production-held'
BINARY_SHA='60c63c44c710ebd4bd19f2797e97d95ddc6d648db650549e56ab786a81fd7810'
USER='mneby-telemt-data'
PROXY='mneby-telemt-data-de9446'
VISITOR='mneby-telemt-data-planeta19946'
PORT=19946
MODES={
 'de':(DE,'visitor-final-owner-telemt.toml','1ec9952b356977e464446b562e9b72c804a3343bdd049c2cd47998c4b1f39adb','127.0.0.1','mneby-telemt-data-de-provider.service','mneby-controller-frp-de-server.service'),
 'planeta':(RU,'client-final-owner-telemt.toml','7c28d92931ebc2bfd64f31be4e381c77d7f2682e86ded1a650582f9caa6788e6','89.125.90.101','mneby-telemt-data-planeta-visitor.service','mneby-controller-frp-planeta-final.service')}
KEYS={'serverAddr','serverPort','user','loginFailExit','auth.method','auth.token','auth.additionalScopes','transport.protocol','transport.tls.enable','transport.tls.trustedCaFile','transport.tls.certFile','transport.tls.keyFile','log.level'}
def req(x,msg):
 if not x:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def sh(*a,stdin=None,check=True,timeout=20):
 p=subprocess.run(a,input=stdin,capture_output=True,timeout=timeout)
 if check:req(p.returncode==0,'command failure '+a[0]+' '+a[1])
 return p.stdout
def text(*a,**kw):return sh(*a,**kw).decode().strip()
def active(n):return text('systemctl','is-active',n,check=False)=='active'
def enabled(n):return text('systemctl','is-enabled',n,check=False)=='enabled'
def prop(n,k):return text('systemctl','show',n,'-p',k,'--value')
def globals_from(s,addr):
 # Existing audited configs consist only of these exact global dotted keys.
 prefix=re.split(r'(?m)^\s*\[\[(?:proxies|visitors)\]\]\s*$',s,maxsplit=1)[0]
 fields={}
 for line in prefix.splitlines():
  l=line.strip()
  if not l or l.startswith('#'):continue
  req('=' in l and not l.startswith('['),'unknown global syntax')
  k,v=map(str.strip,l.split('=',1));req(k in KEYS and k not in fields,'unknown/duplicate global key');fields[k]=v
 req(set(fields)==KEYS,'incomplete globals')
 req(json.loads(fields['serverAddr'])==addr and fields['serverPort']=='41907','server drift')
 req(json.loads(fields['user'])=='mneby-controller' and json.loads(fields['auth.method'])=='token','auth identity drift')
 req(json.loads(fields['transport.protocol'])=='tcp' and fields['transport.tls.enable']=='true','TLS drift')
 req(set(json.loads(fields['auth.additionalScopes']))=={'HeartBeats','NewWorkConns'},'auth scopes drift')
 req(len(json.loads(fields['auth.token']))>=24,'token missing')
 for k in ('transport.tls.trustedCaFile','transport.tls.certFile','transport.tls.keyFile'):
  v=json.loads(fields[k]);req(v.startswith('/root/'),'TLS path drift')
 return fields
def render(s,mode,key):
 home,filename,pin,addr,unit,dependency=MODES[mode]
 req(bool(re.fullmatch(r'[0-9a-f]{64}',key)),'route key')
 f=globals_from(s,addr);f['user']=json.dumps(USER);f['log.level']='"warn"'
 base=''.join(k+' = '+v+'\n' for k,v in f.items())
 if mode=='de':
  extra=f'\n[[proxies]]\nname = "{PROXY}"\ntype = "stcp"\nsecretKey = "{key}"\nlocalIP = "127.0.0.1"\nlocalPort = 9446\n'
 else:
  extra=f'\n[[visitors]]\nname = "{VISITOR}"\ntype = "stcp"\nserverName = "{PROXY}"\nsecretKey = "{key}"\nbindAddr = "127.0.0.1"\nbindPort = {PORT}\n'
 return base+extra
def write(path,data,mode=0o600):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
def install(mode,key):
 home,filename,pin,addr,unit,dep=MODES[mode];home=pathlib.Path(home);binary=home/'frpc';source=home/filename
 req(os.geteuid()==0 and not D.exists() and not (U/unit).exists(),'one-time exact path guard')
 req(binary.is_file() and sha(binary.read_bytes())==BINARY_SHA and source.is_file() and sha(source.read_bytes())==pin,'source/binary pin drift')
 req(active(dep) and enabled(dep),'existing transport not active')
 oldpid=prop(dep,'MainPID');req(oldpid.isdigit() and int(oldpid)>0,'existing service PID')
 if mode=='de':
  req('telemt' in text('ss','-H','-ltnp','sport = :9446'),'actual Telemt listener absent')
 else:
  req(not text('ss','-H','-ltn','sport = :'+str(PORT)),'private listener occupied')
 raw=source.read_text();cfg=render(raw,mode,key)
 for k,v in globals_from(raw,addr).items():
  if k.startswith('transport.tls.') and k.endswith('File'):
   p=pathlib.Path(json.loads(v));req(p.is_file() and not p.is_symlink(),'TLS file missing')
 D.mkdir(mode=0o700);config=D/'data.toml';write(config,cfg.encode())
 try:
  sh(str(binary),'verify','-c',str(config))
  service=f'''[Unit]
Description=Private MNEBY Telemt data STCP {mode}
Wants=network-online.target {dep}
After=network-online.target {dep}
[Service]
Type=simple
ExecStart={binary} -c {config}
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
UMask=0077
[Install]
WantedBy=multi-user.target
'''
  write(U/unit,service.encode(),0o644)
  sh('systemd-analyze','verify',str(U/unit),timeout=30);sh('systemctl','daemon-reload')
  sh('systemctl','enable','--now',unit,timeout=35)
  for _ in range(15):
   if active(unit):
    if mode=='de' or ('127.0.0.1:'+str(PORT)) in text('ss','-H','-ltn','sport = :'+str(PORT)):break
   time.sleep(1)
  else:raise RuntimeError('new route not ready')
  req(active(dep) and prop(dep,'MainPID')==oldpid,'existing transport changed')
  req(sha(source.read_bytes())==pin,'existing config changed')
  req(active(unit) and enabled(unit),'new service not persistent')
  if mode=='planeta':
   rows=text('ss','-H','-ltn','sport = :'+str(PORT)).splitlines()
   req(len(rows)==1 and '127.0.0.1:'+str(PORT) in rows[0],'unexpected bind')
 except Exception:
  sh('systemctl','disable','--now',unit,check=False)
  if (U/unit).is_file() and not (U/unit).is_symlink(): (U/unit).unlink()
  sh('systemctl','daemon-reload',check=False)
  if config.is_file():config.unlink()
  D.rmdir()
  raise
 return {'mode':mode,'private_stcp_persistent':True,'existing_transport_pid_unchanged':True,'existing_config_unchanged':True,'new_public_listener':False,'local_port':9446 if mode=='de' else PORT}
def de(g):
 req(g['approved'] is True and g['private_only'] is True,'approval')
 age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g['approved_at'].replace('Z','+00:00'))).total_seconds();req(0<=age<180,'stale gate')
 pub=g['target_pubkey'];req(pub.startswith('-----BEGIN PUBLIC KEY-----\n') and pub.endswith('-----END PUBLIC KEY-----\n'),'recipient format')
 key=secrets.token_hex(32)
 fd,name=tempfile.mkstemp(prefix='mneby-telemt-pub-',dir='/run')
 try:
  with os.fdopen(fd,'w') as f:f.write(pub)
  c=sh('openssl','pkeyutl','-encrypt','-pubin','-inkey',name,'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256',stdin=key.encode())
  req(len(c)==384,'recipient modulus')
 finally:os.unlink(name)
 print(json.dumps(install('de',key)),flush=True)
 print('TELEMT_STCP_SEALED_KEY='+base64.b64encode(c).decode(),flush=True)
def planeta(c):
 p=R/'recipient.pem';req(p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and stat.S_IMODE(p.stat().st_mode)==0o600,'ephemeral recipient missing')
 key=sh('openssl','pkeyutl','-decrypt','-inkey',str(p),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256',stdin=base64.b64decode(c,validate=True)).decode()
 try:print(json.dumps(install('planeta',key)),flush=True)
 finally:
  p.unlink()
  (R/'public.pem').unlink();R.rmdir()
def selftest():
 vals={'serverAddr':'"127.0.0.1"','serverPort':'41907','user':'"mneby-controller"','loginFailExit':'false','auth.method':'"token"','auth.token':json.dumps('z'*40),'auth.additionalScopes':'["HeartBeats","NewWorkConns"]','transport.protocol':'"tcp"','transport.tls.enable':'true','transport.tls.trustedCaFile':'"/root/test/ca"','transport.tls.certFile':'"/root/test/cert"','transport.tls.keyFile':'"/root/test/key"','log.level':'"info"'}
 s=''.join(k+' = '+v+'\n' for k,v in vals.items())+'\n[[visitors]]\nname="old"\nsecretKey="old-key"\n'
 z=render(s,'de','c'*64);assert 'name = "'+PROXY+'"' in z and 'localPort = 9446' in z and 'old-key' not in z and '[[visitors]]' not in z
 z=render(s.replace('"127.0.0.1"','"89.125.90.101"',1),'planeta','a'*64);assert 'bindPort = 19946' in z and '[[proxies]]' not in z
 try:render(s.replace('transport.tls.enable = true','transport.tls.enable = false'),'de','a'*64)
 except RuntimeError:pass
 else:raise AssertionError('TLS required')
 print('TELEMT_STCP_FIXTURE_PASS')
if __name__=='__main__':
 try:
  if sys.argv[1:]==['--selftest']:selftest()
  elif sys.argv[1]=='de':de(json.loads(pathlib.Path(sys.argv[2]).read_text()))
  elif sys.argv[1]=='planeta':planeta(sys.argv[2])
  else:raise RuntimeError('mode')
 except Exception as e:print('TELEMT_STCP_GUARD_FAILED',type(e).__name__,flush=True);sys.exit(1)

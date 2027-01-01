#!/usr/bin/env python3
"""Stage one independent owner Telemt admin STCP on inactive controller41907.
No activation, no changes to 41908, old customers or old SSH tunnel.
"""
import argparse,pathlib,os,stat,subprocess,re,json,secrets,base64,socket
from pathlib import Path
def req(v,m):
 if not v:raise RuntimeError(m)
def safe(p):
 s=p.lstat()
 req(stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_uid==0 and s.st_mode&0o077==0,'unsafe file')
 return p
def put(p,b):
 req(not p.exists() and not p.is_symlink(),'refuse overwrite')
 with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:f.write(b);os.fsync(f.fileno())
def run(a,inp=None):
 r=subprocess.run(a,input=inp,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=25)
 req(r.returncode==0,'validation failed')
 return r.stdout
def free(p):
 s=socket.socket()
 try:s.bind(('127.0.0.1',p))
 finally:s.close()
def stage(d,side):
 req(not any(d.glob('ACTIVATE_*')),'controller already active')
 key=safe(d/'owner-telemt-service.key').read_text()
 req(re.fullmatch(r'[0-9a-f]{64}',key),'bad fresh key')
 base=safe(d/('visitor-final.toml' if side=='de' else 'client-final.toml'));src=base.read_bytes();s=src.decode()
 req('serverPort = 41907\n' in s and 'user = "mneby-controller"\n' in s and 'transport.tls.enable = true\n' in s,'wrong held base')
 req('serverAddr = "'+('127.0.0.1' if side=='de' else '89.125.90.101')+'"\n' in s,'wrong controller peer')
 expected={'mneby-db-visitor','mneby-cabinet-visitor','mneby-worker-visitor'} if side=='de' else {'mneby-db','mneby-cabinet','mneby-worker'}
 req(set(re.findall(r'^name = "([a-z0-9-]+)"$',s,re.M))==expected and len(re.findall(r'^type = "stcp"$',s,re.M))==3,'wrong base service scope')
 used=set(re.findall(r'^(?:auth\.token|secretKey) = "([a-f0-9]{64})"$',s,re.M))
 req(len(used)==4 and key not in used,'credential collision')
 if side=='de':
  req('bindPort = 55433\n' in s and 'bindPort = 8793\n' in s and 'bindPort = 8794\n' in s,'wrong existing visitors')
  extension=f'''
[[proxies]]
name = "mneby-owner-telemt-admin-de"
type = "stcp"
secretKey = "{key}"
localIP = "127.0.0.1"
localPort = 9096
'''
  target=d/'visitor-final-owner-telemt.toml'
 else:
  req('localPort = 55433\n' in s and 'localPort = 8793\n' in s,'wrong target ports')
  block=r'(name = "mneby-worker"\ntype = "stcp"\nsecretKey = "[0-9a-f]{64}"\nlocalIP = "127\.0\.0\.1"\n)localPort = (8794|18794)'
  s,n=re.subn(block,lambda m:m.group(1)+'localPort = 18794',s)
  req(n==1,'wrong worker mapping')
  free(19096)
  extension=f'''
[[visitors]]
name = "mneby-owner-telemt-admin-de-visitor"
type = "stcp"
serverName = "mneby-owner-telemt-admin-de"
secretKey = "{key}"
bindAddr = "127.0.0.1"
bindPort = 19096
'''
  target=d/'client-final-owner-telemt.toml'
 out=(s+extension).encode()
 req(len(re.findall(rb'^type = "stcp"$',out,re.M))==4,'wrong extended scope')
 put(target,out);run([str(d/'frpc'),'verify','-c',str(target)])
 if side=='planeta':
  binary=Path('/usr/lib/systemd/systemd-socket-proxyd')
  req(binary.is_file() and os.access(binary,os.X_OK),'socket-proxyd unavailable')
  path=Path('/run/mnebyvpn-owner-mtproxy/telemt.sock')
  req(not path.exists() and not path.is_symlink(),'existing owner socket')
  name='mneby-owner-telemt-private'
  marker=d/'ACTIVATE_OWNER_TELEMT_APPROVED'
  put(d/(name+'.socket'),('[Unit]\nDescription=Private owner Telemt Unix capability after controller transport verified\nConditionPathExists='+str(marker)+'\n[Socket]\nListenStream='+str(path)+'\nSocketMode=0600\nSocketUser=13096\nSocketGroup=13096\nDirectoryMode=0751\nAccept=no\nService='+name+'.service\n[Install]\nWantedBy=sockets.target\n').encode())
  put(d/(name+'.service'),('[Unit]\nDescription=Exact owner Telemt private STCP visitor\n[Service]\nExecStart='+str(binary)+' 127.0.0.1:19096\nDynamicUser=yes\nNoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nCapabilityBoundingSet=\nRestrictAddressFamilies=AF_INET AF_UNIX\nIPAddressDeny=any\nIPAddressAllow=127.0.0.0/8\nStandardOutput=null\nStandardError=null\n').encode())
  run(['systemd-analyze','verify',str(d/(name+'.socket')),str(d/(name+'.service'))])
 print(json.dumps({'owner_telemt_fourth_scoped_service_held':True,'side':side,'existing_three_preserved':True,'worker18794_mapping_verified':side=='planeta','no_public_listener':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',choices=('de','planeta'),required=True);a.add_argument('--mode',choices=('de-init','planeta-import','stage'),required=True);a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path);x=a.parse_args()
 d=x.directory;req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  key=secrets.token_hex(32).encode()
  put(d/'owner-telemt-service.key',key)
  cipher=run(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],key)
  print(json.dumps({'owner_telemt_ciphertext_b64':base64.b64encode(cipher).decode(),'only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  k=safe(d/'owner-telemt-exchange.key')
  key=run(['openssl','pkeyutl','-decrypt','-inkey',str(k),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  put(d/'owner-telemt-service.key',key)
  stage(d,x.side);k.unlink();(d/'owner-telemt-exchange.pub').unlink(missing_ok=True);return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('OWNER_TELEMT_HELD_BLOCKED:'+type(e).__name__)

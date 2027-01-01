#!/usr/bin/env python3
"""Stage two narrowly scoped DoT services on reviewed existing private FRP. No runtime mutation."""
import argparse,pathlib,json,os,stat,secrets,subprocess,re,base64,socket
from pathlib import Path
KEYS={'dot_up','dot_down'}
def req(ok,msg):
 if not ok:raise RuntimeError(msg)
def protected(p):
 s=p.lstat()
 req(stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_uid==0 and not s.st_mode&0o077,'unsafe material')
 return p
def write(p,b):
 req(not p.exists() and not p.is_symlink(),'refuse overwrite')
 with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:f.write(b);os.fsync(f.fileno())
def command(a,inp=None):
 r=subprocess.run(a,input=inp,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
 req(r.returncode==0,'command failed')
 return r.stdout
def free(port):
 s=socket.socket()
 try:s.bind(('127.0.0.1',port))
 finally:s.close()
def stage(d,side):
 old=protected(d/'client-final.held.toml'); src=old.read_bytes(); original=src.decode()
 req('serverPort = 41908\n' in original and 'user = "bandbook-relay"\n' in original and 'transport.tls.enable = true\n' in original,'wrong old client')
 req('serverAddr = "'+('127.0.0.1' if side=='de' else '89.125.90.101')+'"\n' in original,'wrong old peer')
 oldnames=set(re.findall(r'^name = "([a-z0-9-]+)"
 req(len(oldkeys)==4,'old secret collision')
 keyfile=protected(d/'dot5-secrets.json'); keys=json.loads(keyfile.read_bytes())
 req(set(keys)==KEYS and all(re.fullmatch(r'[0-9a-f]{64}',v) for v in keys.values()) and len(set(keys.values())|oldkeys)==6,'key collision')
 if side=='de':
  free(18858)
  req(Path('/sys/class/net').exists(),'network absent')
  addition=f"""
[[proxies]]
name = "mneby-dot-origin-de"
type = "stcp"
secretKey = "{keys['dot_up']}"
localIP = "10.66.77.1"
localPort = 1853

[[visitors]]
name = "mneby-dot-personal-planeta-visitor"
type = "stcp"
serverName = "mneby-dot-personal-planeta"
secretKey = "{keys['dot_down']}"
bindAddr = "127.0.0.1"
bindPort = 18858
"""
 else:
  free(11853)
  addition=f"""
[[proxies]]
name = "mneby-dot-personal-planeta"
type = "stcp"
secretKey = "{keys['dot_down']}"
localIP = "127.0.0.1"
localPort = 8858

[[visitors]]
name = "mneby-dot-origin-de-visitor"
type = "stcp"
serverName = "mneby-dot-origin-de"
secretKey = "{keys['dot_up']}"
bindAddr = "127.0.0.1"
bindPort = 11853
"""
 target=d/'client-final-dot5.held.toml'; out=src+addition.encode()
 req(out[:len(src)]==src and len(re.findall(r'^type = "stcp"
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=protected(d/'server.held.toml').read_text()
  req('maxPortsPerClient = 3\n' in s and 'proxyBindAddr = "127.0.0.1"\n' in s and 'bindPort = 41908\n' in s,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)
,original,re.M))
 req(oldnames==({'bandbook-ws-de','mneby-node-rpc-de','bandbook-decoy-planeta-visitor'} if side=='de' else {'bandbook-decoy-planeta','bandbook-ws-de-visitor','mneby-node-rpc-de-visitor'}),'wrong existing three scoped services')
 req(len(re.findall(r'^type = "stcp"
 req(len(oldkeys)==4,'old secret collision')
 keyfile=protected(d/'dot5-secrets.json'); keys=json.loads(keyfile.read_bytes())
 req(set(keys)==KEYS and all(re.fullmatch(r'[0-9a-f]{64}',v) for v in keys.values()) and len(set(keys.values())|oldkeys)==6,'key collision')
 if side=='de':
  free(18858)
  req(Path('/sys/class/net').exists(),'network absent')
  addition=f"""
[[proxies]]
name = "mneby-dot-origin-de"
type = "stcp"
secretKey = "{keys['dot_up']}"
localIP = "10.66.77.1"
localPort = 1853

[[visitors]]
name = "mneby-dot-personal-planeta-visitor"
type = "stcp"
serverName = "mneby-dot-personal-planeta"
secretKey = "{keys['dot_down']}"
bindAddr = "127.0.0.1"
bindPort = 18858
"""
 else:
  free(11853)
  addition=f"""
[[proxies]]
name = "mneby-dot-personal-planeta"
type = "stcp"
secretKey = "{keys['dot_down']}"
localIP = "127.0.0.1"
localPort = 8858

[[visitors]]
name = "mneby-dot-origin-de-visitor"
type = "stcp"
serverName = "mneby-dot-origin-de"
secretKey = "{keys['dot_up']}"
bindAddr = "127.0.0.1"
bindPort = 11853
"""
 target=d/'client-final-dot5.held.toml'; out=src+addition.encode()
 n=tomllib.loads(out.decode())
 req(n['proxies'][:-1]==o['proxies'] and n['visitors'][:-1]==o['visitors'] and all(n[k]==o[k] for k in o if k not in ('proxies','visitors')),'existing config changed')
 req(all(x['type']=='stcp' for x in n['proxies']+n['visitors']),'non STCP')
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=tomllib.loads(protected(d/'server.held.toml').read_text())
  req(s['maxPortsPerClient']==3 and s['proxyBindAddr']=='127.0.0.1' and s['bindPort']==41908,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)
,original,re.M))==3,'not exact 3 STCP')
 oldkeys=set(re.findall(r'^(?:auth.token|secretKey) = "([a-f0-9]{64})"
 req(len(oldkeys)==4,'old secret collision')
 keyfile=protected(d/'dot5-secrets.json'); keys=json.loads(keyfile.read_bytes())
 req(set(keys)==KEYS and all(re.fullmatch(r'[0-9a-f]{64}',v) for v in keys.values()) and len(set(keys.values())|oldkeys)==6,'key collision')
 if side=='de':
  free(18858)
  req(Path('/sys/class/net').exists(),'network absent')
  addition=f"""
[[proxies]]
name = "mneby-dot-origin-de"
type = "stcp"
secretKey = "{keys['dot_up']}"
localIP = "10.66.77.1"
localPort = 1853

[[visitors]]
name = "mneby-dot-personal-planeta-visitor"
type = "stcp"
serverName = "mneby-dot-personal-planeta"
secretKey = "{keys['dot_down']}"
bindAddr = "127.0.0.1"
bindPort = 18858
"""
 else:
  free(11853)
  addition=f"""
[[proxies]]
name = "mneby-dot-personal-planeta"
type = "stcp"
secretKey = "{keys['dot_down']}"
localIP = "127.0.0.1"
localPort = 8858

[[visitors]]
name = "mneby-dot-origin-de-visitor"
type = "stcp"
serverName = "mneby-dot-origin-de"
secretKey = "{keys['dot_up']}"
bindAddr = "127.0.0.1"
bindPort = 11853
"""
 target=d/'client-final-dot5.held.toml'; out=src+addition.encode()
 n=tomllib.loads(out.decode())
 req(n['proxies'][:-1]==o['proxies'] and n['visitors'][:-1]==o['visitors'] and all(n[k]==o[k] for k in o if k not in ('proxies','visitors')),'existing config changed')
 req(all(x['type']=='stcp' for x in n['proxies']+n['visitors']),'non STCP')
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=tomllib.loads(protected(d/'server.held.toml').read_text())
  req(s['maxPortsPerClient']==3 and s['proxyBindAddr']=='127.0.0.1' and s['bindPort']==41908,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)
,original,re.M))
 req(len(oldkeys)==4,'old secret collision')
 keyfile=protected(d/'dot5-secrets.json'); keys=json.loads(keyfile.read_bytes())
 req(set(keys)==KEYS and all(re.fullmatch(r'[0-9a-f]{64}',v) for v in keys.values()) and len(set(keys.values())|oldkeys)==6,'key collision')
 if side=='de':
  free(18858)
  req(Path('/sys/class/net').exists(),'network absent')
  addition=f"""
[[proxies]]
name = "mneby-dot-origin-de"
type = "stcp"
secretKey = "{keys['dot_up']}"
localIP = "10.66.77.1"
localPort = 1853

[[visitors]]
name = "mneby-dot-personal-planeta-visitor"
type = "stcp"
serverName = "mneby-dot-personal-planeta"
secretKey = "{keys['dot_down']}"
bindAddr = "127.0.0.1"
bindPort = 18858
"""
 else:
  free(11853)
  addition=f"""
[[proxies]]
name = "mneby-dot-personal-planeta"
type = "stcp"
secretKey = "{keys['dot_down']}"
localIP = "127.0.0.1"
localPort = 8858

[[visitors]]
name = "mneby-dot-origin-de-visitor"
type = "stcp"
serverName = "mneby-dot-origin-de"
secretKey = "{keys['dot_up']}"
bindAddr = "127.0.0.1"
bindPort = 11853
"""
 target=d/'client-final-dot5.held.toml'; out=src+addition.encode()
 n=tomllib.loads(out.decode())
 req(n['proxies'][:-1]==o['proxies'] and n['visitors'][:-1]==o['visitors'] and all(n[k]==o[k] for k in o if k not in ('proxies','visitors')),'existing config changed')
 req(all(x['type']=='stcp' for x in n['proxies']+n['visitors']),'non STCP')
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=tomllib.loads(protected(d/'server.held.toml').read_text())
  req(s['maxPortsPerClient']==3 and s['proxyBindAddr']=='127.0.0.1' and s['bindPort']==41908,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)
,out.decode(),re.M))==5,'existing config changed or non STCP')
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=tomllib.loads(protected(d/'server.held.toml').read_text())
  req(s['maxPortsPerClient']==3 and s['proxyBindAddr']=='127.0.0.1' and s['bindPort']==41908,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)
,original,re.M))
 req(oldnames==({'bandbook-ws-de','mneby-node-rpc-de','bandbook-decoy-planeta-visitor'} if side=='de' else {'bandbook-decoy-planeta','bandbook-ws-de-visitor','mneby-node-rpc-de-visitor'}),'wrong existing three scoped services')
 req(len(re.findall(r'^type = "stcp"
 req(len(oldkeys)==4,'old secret collision')
 keyfile=protected(d/'dot5-secrets.json'); keys=json.loads(keyfile.read_bytes())
 req(set(keys)==KEYS and all(re.fullmatch(r'[0-9a-f]{64}',v) for v in keys.values()) and len(set(keys.values())|oldkeys)==6,'key collision')
 if side=='de':
  free(18858)
  req(Path('/sys/class/net').exists(),'network absent')
  addition=f"""
[[proxies]]
name = "mneby-dot-origin-de"
type = "stcp"
secretKey = "{keys['dot_up']}"
localIP = "10.66.77.1"
localPort = 1853

[[visitors]]
name = "mneby-dot-personal-planeta-visitor"
type = "stcp"
serverName = "mneby-dot-personal-planeta"
secretKey = "{keys['dot_down']}"
bindAddr = "127.0.0.1"
bindPort = 18858
"""
 else:
  free(11853)
  addition=f"""
[[proxies]]
name = "mneby-dot-personal-planeta"
type = "stcp"
secretKey = "{keys['dot_down']}"
localIP = "127.0.0.1"
localPort = 8858

[[visitors]]
name = "mneby-dot-origin-de-visitor"
type = "stcp"
serverName = "mneby-dot-origin-de"
secretKey = "{keys['dot_up']}"
bindAddr = "127.0.0.1"
bindPort = 11853
"""
 target=d/'client-final-dot5.held.toml'; out=src+addition.encode()
 n=tomllib.loads(out.decode())
 req(n['proxies'][:-1]==o['proxies'] and n['visitors'][:-1]==o['visitors'] and all(n[k]==o[k] for k in o if k not in ('proxies','visitors')),'existing config changed')
 req(all(x['type']=='stcp' for x in n['proxies']+n['visitors']),'non STCP')
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=tomllib.loads(protected(d/'server.held.toml').read_text())
  req(s['maxPortsPerClient']==3 and s['proxyBindAddr']=='127.0.0.1' and s['bindPort']==41908,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)
,original,re.M))==3,'not exact 3 STCP')
 oldkeys=set(re.findall(r'^(?:auth.token|secretKey) = "([a-f0-9]{64})"
 req(len(oldkeys)==4,'old secret collision')
 keyfile=protected(d/'dot5-secrets.json'); keys=json.loads(keyfile.read_bytes())
 req(set(keys)==KEYS and all(re.fullmatch(r'[0-9a-f]{64}',v) for v in keys.values()) and len(set(keys.values())|oldkeys)==6,'key collision')
 if side=='de':
  free(18858)
  req(Path('/sys/class/net').exists(),'network absent')
  addition=f"""
[[proxies]]
name = "mneby-dot-origin-de"
type = "stcp"
secretKey = "{keys['dot_up']}"
localIP = "10.66.77.1"
localPort = 1853

[[visitors]]
name = "mneby-dot-personal-planeta-visitor"
type = "stcp"
serverName = "mneby-dot-personal-planeta"
secretKey = "{keys['dot_down']}"
bindAddr = "127.0.0.1"
bindPort = 18858
"""
 else:
  free(11853)
  addition=f"""
[[proxies]]
name = "mneby-dot-personal-planeta"
type = "stcp"
secretKey = "{keys['dot_down']}"
localIP = "127.0.0.1"
localPort = 8858

[[visitors]]
name = "mneby-dot-origin-de-visitor"
type = "stcp"
serverName = "mneby-dot-origin-de"
secretKey = "{keys['dot_up']}"
bindAddr = "127.0.0.1"
bindPort = 11853
"""
 target=d/'client-final-dot5.held.toml'; out=src+addition.encode()
 n=tomllib.loads(out.decode())
 req(n['proxies'][:-1]==o['proxies'] and n['visitors'][:-1]==o['visitors'] and all(n[k]==o[k] for k in o if k not in ('proxies','visitors')),'existing config changed')
 req(all(x['type']=='stcp' for x in n['proxies']+n['visitors']),'non STCP')
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=tomllib.loads(protected(d/'server.held.toml').read_text())
  req(s['maxPortsPerClient']==3 and s['proxyBindAddr']=='127.0.0.1' and s['bindPort']==41908,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)
,original,re.M))
 req(len(oldkeys)==4,'old secret collision')
 keyfile=protected(d/'dot5-secrets.json'); keys=json.loads(keyfile.read_bytes())
 req(set(keys)==KEYS and all(re.fullmatch(r'[0-9a-f]{64}',v) for v in keys.values()) and len(set(keys.values())|oldkeys)==6,'key collision')
 if side=='de':
  free(18858)
  req(Path('/sys/class/net').exists(),'network absent')
  addition=f"""
[[proxies]]
name = "mneby-dot-origin-de"
type = "stcp"
secretKey = "{keys['dot_up']}"
localIP = "10.66.77.1"
localPort = 1853

[[visitors]]
name = "mneby-dot-personal-planeta-visitor"
type = "stcp"
serverName = "mneby-dot-personal-planeta"
secretKey = "{keys['dot_down']}"
bindAddr = "127.0.0.1"
bindPort = 18858
"""
 else:
  free(11853)
  addition=f"""
[[proxies]]
name = "mneby-dot-personal-planeta"
type = "stcp"
secretKey = "{keys['dot_down']}"
localIP = "127.0.0.1"
localPort = 8858

[[visitors]]
name = "mneby-dot-origin-de-visitor"
type = "stcp"
serverName = "mneby-dot-origin-de"
secretKey = "{keys['dot_up']}"
bindAddr = "127.0.0.1"
bindPort = 11853
"""
 target=d/'client-final-dot5.held.toml'; out=src+addition.encode()
 n=tomllib.loads(out.decode())
 req(n['proxies'][:-1]==o['proxies'] and n['visitors'][:-1]==o['visitors'] and all(n[k]==o[k] for k in o if k not in ('proxies','visitors')),'existing config changed')
 req(all(x['type']=='stcp' for x in n['proxies']+n['visitors']),'non STCP')
 write(target,out); command([str(d/'frpc'),'verify','-c',str(target)])
 if side=='de':
  s=tomllib.loads(protected(d/'server.held.toml').read_text())
  req(s['maxPortsPerClient']==3 and s['proxyBindAddr']=='127.0.0.1' and s['bindPort']==41908,'wrong server scope')
  # Three actual DE proxies, two actual Planeta proxies; old limit already sufficient, no new public ports.
 print(json.dumps({'side':side,'five_scoped_services':True,'existing_three_unchanged':True,'new_visitor_loopback_only':True,'server_limit_unchanged_sufficient':True,'no_activation':True}),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('directory',type=Path);a.add_argument('--side',required=True,choices=('de','planeta'));a.add_argument('--mode',required=True,choices=('de-init','planeta-import','stage'));a.add_argument('--peer-public',type=Path);a.add_argument('--ciphertext',type=Path)
 x=a.parse_args();d=x.directory
 req(d==d.resolve() and d.stat().st_uid==0 and d.stat().st_mode&0o077==0,'unsafe directory')
 os.umask(0o077)
 if x.mode=='de-init':
  req(x.side=='de' and x.peer_public,'wrong role')
  material=json.dumps({k:secrets.token_hex(32) for k in KEYS},separators=(',',':')).encode()
  req(len(material)<190,'OAEP limit')
  write(d/'dot5-secrets.json',material)
  cipher=command(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(x.peer_public),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],material)
  print(json.dumps({'dot5_ciphertext_b64':base64.b64encode(cipher).decode(),'public_only_ciphertext':True}),flush=True)
 elif x.mode=='planeta-import':
  req(x.side=='planeta' and x.ciphertext,'wrong role')
  key=protected(d/'dot5-exchange.key')
  material=command(['openssl','pkeyutl','-decrypt','-inkey',str(key),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],base64.b64decode(x.ciphertext.read_bytes(),validate=True))
  write(d/'dot5-secrets.json',material)
  stage(d,x.side);key.unlink();(d/'dot5-exchange.pub').unlink(missing_ok=True)
  return
 stage(d,x.side)
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('DOT5_HELD_BLOCKED:'+type(e).__name__)

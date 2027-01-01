#!/usr/bin/env python3
"""Held exact old DE vhost callback retryable fence, no mutation unless explicit caller gate.
Does not read or print protected callback paths; only exact known source hashes."""
import pathlib,hashlib,os,re,json,subprocess,argparse
from pathlib import Path
FILES={
 '/etc/nginx/sites-available/mnebyvpn-telegram-8443.conf':'aa87dbb6a0c92b335f4b9128f5c62a563843d2e3b57fb3c72c41fba1ca37c9d9',
 '/etc/nginx/sites-available/mnebyvpn-relocated.conf':'46fe8d56c1909353c37a9eec6c0e3f9925e4a69f4a11e290293388fe92082cf1',
}
def req(x,m):
 if not x:raise RuntimeError(m)
def render(s):
 req(len(re.findall(r'^\s*server\s*{',s,re.M))==1,'one server required')
 locs=list(re.finditer(r'^([ \t]*)location\s+([^\n{]+)\s*{',s,re.M))
 tg=[m for m in locs if 'telegram' in m.group(2).lower() and ('webhook' in m.group(2).lower() or 'callback' in m.group(2).lower())]
 req(len(tg)==1,'exact single Telegram callback required')
 generic=[m for m in locs if m.group(2).strip()=='/']
 req(len(generic)==1,'exact app fallback required')
 req(not any('/webhooks/yookassa' in m.group(2) or '/webhooks/prodamus' in m.group(2) for m in locs),'existing payment location')
 a=tg[0];b=generic[0]
 edits=[(a.end(),'\n'+a.group(1)+'    add_header Retry-After 60 always;\n'+a.group(1)+'    return 503;\n'),(b.start(),b.group(1)+'location = /webhooks/yookassa { add_header Retry-After 60 always; return 503; }\n'+b.group(1)+'location = /webhooks/prodamus { add_header Retry-After 60 always; return 503; }\n')]
 for i,v in sorted(edits,reverse=True):s=s[:i]+v+s[i:]
 return s
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--stage',type=Path,required=True);a=ap.parse_args();d=a.stage
 req(not d.exists(),'stage already exists');os.umask(0o077)
 configs={}
 for name,expected in FILES.items():
  p=Path(name);req(p.is_file() and not p.is_symlink(),'bad source')
  data=p.read_bytes();req(hashlib.sha256(data).hexdigest()==expected,'old source drift')
  new=render(data.decode()).encode()
  configs[p.name]=(data,new,expected)
 d.mkdir(mode=0o700)
 for name,(old,new,expected) in configs.items():
  (d/(name+'.original')).write_bytes(old);(d/(name+'.held')).write_bytes(new)
 print(json.dumps({'held_callback_fence':True,'exact_vhosts':len(configs),'telegram503':len(configs),'payment503_each':len(configs)*2,'old_files_changed':False,'public_routes_changed':False,'source_values_logged':False,'hashes':{n:hashlib.sha256(v[1]).hexdigest() for n,v in configs.items()}}))
if __name__=='__main__':
 try:main()
 except Exception as e:raise SystemExit('FENCE_HELD_BLOCKED:'+type(e).__name__)

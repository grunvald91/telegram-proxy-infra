import pathlib,re,json,hashlib,stat,subprocess
def blocks(s,pattern):
 for m in re.finditer(pattern,s,re.M):
  start=s.index("{",m.start());depth=1;j=start+1
  while j<len(s) and depth:
   c=s[j]
   if c=="{":depth+=1
   elif c=="}":depth-=1
   j+=1
  if depth: raise RuntimeError("unbalanced")
  yield s[m.start():j]
found=[]
for p in pathlib.Path("/etc/nginx/sites-enabled").iterdir():
 if not p.is_file():continue
 raw=p.read_bytes();s=raw.decode()
 if not re.search(r"(?m)^\s*server_name\s+[^;]*\bbandbook\.site\b[^;]*;",s):continue
 out=[]
 for name in ("sync","audio"):
  matches=list(blocks(s,r"(?m)^\s*location\s+(?:\^~\s+)?/"+name+r"/\s*\{"))
  for b in matches:
   clean=[]
   for l in b.splitlines():
    x=l.strip()
    if not x or x.startswith("#"):continue
    if re.match(r"^(location|proxy_pass|proxy_set_header|proxy_http_version|proxy_(?:request_)?buffering|proxy_(?:read|send|connect)_timeout|client_(?:max_body_size|body_timeout)|access_log|error_log|proxy_ssl_\w+)\b",x):
     if any(k in x.lower() for k in ("password","token","secret","authorization","cookie")):raise RuntimeError("protected directive")
     clean.append(x)
    elif x!="}": clean.append("UNREPORTED_DIRECTIVE:"+x.split()[0])
   out.append({"name":name,"sha256":hashlib.sha256(b.encode()).hexdigest(),"directives":clean})
 if out:found.append({"path":str(p),"resolved":str(p.resolve()),"sha256":hashlib.sha256(raw).hexdigest(),"size":len(raw),"mode":oct(stat.S_IMODE(p.stat().st_mode)),"blocks":out})
assert len(found)==1 and len(found[0]["blocks"])==2
stream=pathlib.Path("/etc/nginx/streams.d/01-mtproxy-443.conf").read_text()
print(json.dumps({"vhost":found[0],"stream_proxy_bind_transparent":bool(re.search(r"proxy_bind\s+[^;]*transparent",stream)),"stream_proxy_protocol":bool(re.search(r"proxy_protocol\s+on",stream))},sort_keys=True))

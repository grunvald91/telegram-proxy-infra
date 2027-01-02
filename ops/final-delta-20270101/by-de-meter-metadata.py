import hashlib,json,os,pathlib,re,stat,subprocess,sys,urllib.parse
P=pathlib.Path
def run(a):return subprocess.check_output(a,text=True,stderr=subprocess.DEVNULL,timeout=12)
def path_ok(v):return re.fullmatch(r'/(?:root|etc|opt|usr|srv|var|run)/[A-Za-z0-9_./@+-]{1,250}',v) is not None and '..' not in P(v).parts
def meta(p):
 try:
  s=P(p).lstat()
  if stat.S_ISREG(s.st_mode) and s.st_size<=16*1024**2 and not P(p).is_symlink():return {"path":p,"uid":s.st_uid,"mode":oct(stat.S_IMODE(s.st_mode)),"size":s.st_size,"sha256":hashlib.sha256(P(p).read_bytes()).hexdigest()}
 except OSError:pass
 return {"path":p,"regular":False}
def audit(u):
 vals=dict(line.split('=',1) for line in run(["systemctl","show","--property=ActiveState,SubState,MainPID,WorkingDirectory,User,EnvironmentFiles,ExecStart,FragmentPath",u]).splitlines())
 pid=int(vals.get("MainPID","0"));rec={"unit":u,"state":vals.get("ActiveState"),"substate":vals.get("SubState"),"user":vals.get("User"),"working_directory":vals.get("WorkingDirectory","") if path_ok(vals.get("WorkingDirectory","")) else None}
 ep=set(re.findall(r'(?<!\S)(/[A-Za-z0-9_./@+-]+)',vals.get("EnvironmentFiles","")))
 rec["env_files"]=[meta(x) for x in sorted(ep) if path_ok(x)]
 rec["unit_file"]=meta(vals["FragmentPath"]) if path_ok(vals.get("FragmentPath","")) else None
 if pid>0:
  args=P(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
  decoded=[x.decode(errors="replace") for x in args if x]
  cwd=os.readlink(f"/proc/{pid}/cwd")
  paths=[]
  for a in decoded[:12]:
   p=a if path_ok(a) else (str(P(cwd)/a) if re.fullmatch(r'[A-Za-z0-9_./+-]+\.(?:py|js|ts|mjs|sh)',a) and path_ok(cwd) else '')
   if path_ok(p):paths.append(meta(p))
  rec["process_paths"]=paths
  rec["flags_only"]=sorted({x.split("=",1)[0] for x in decoded if re.fullmatch(r'--[A-Za-z][A-Za-z0-9-]{1,60}(?:=.*)?',x)})
  env=P(f"/proc/{pid}/environ").read_bytes().split(b"\0")
  rec["runtime_env_keys"]=sorted({x.partition(b'=')[0].decode() for x in env if re.fullmatch(rb'[A-Z][A-Z0-9_]{0,100}',x.partition(b'=')[0])})
  if u=="mnebyvpn-by-de-dns-meter.service":
   forwards=[]
   for i,a in enumerate(decoded):
    if a in ("-R","-L") and i+1<len(decoded):v=decoded[i+1];kind=a[1:]
    elif a.startswith(("-R","-L")):kind=a[1];v=a[2:]
    else:continue
    if re.fullmatch(r'(?:127\.0\.0\.1|10\.66\.77\.[12]):[0-9]{1,5}:(?:127\.0\.0\.1|10\.66\.77\.[12]):[0-9]{1,5}',v):forwards.append({"direction":kind,"mapping":v})
   rec["exact_private_forwards"]=forwards
  if u=="mnebydns-by-de-customer.service":
   ev={x.partition(b'=')[0]:x.partition(b'=')[2] for x in env if b'=' in x}
   p=ev.get(b'MNEBYDNS_BY_METER_DSN_FILE',b'').decode()
   if re.fullmatch(r'/run/credentials/mnebydns-by-de-customer\.service/[A-Za-z0-9_.-]+',p):
    st=P(p).lstat()
    if stat.S_ISREG(st.st_mode) and st.st_size<=4096:
     try:
      d=urllib.parse.urlsplit(P(p).read_text().strip());user=urllib.parse.unquote(d.username or "")
      if d.scheme in ("postgres","postgresql") and user=="mnebyvpn_by_de_dns_node" and d.hostname in ("127.0.0.1","10.66.77.2") and d.path=="/mnebyvpn_stage" and d.port:
       rec["meter_dsn_identity"]={"path":p,"scheme":d.scheme,"username":user,"host":d.hostname,"port":d.port,"database":d.path[1:],"credential_present":bool(d.password)}
     except Exception:rec["meter_dsn_identity"]="unverified"
   rec["load_credential_names"]=sorted(set(re.findall(r'\b[A-Za-z0-9_.-]+(?=:)',run(["systemctl","show","--property=LoadCredential","--value",u]))))
  rec["tcp_listener_ports"]=sorted({int(m.group(1)) for row in run(["ss","-lntp"]).splitlines() if f'pid={pid},' in row for m in [re.search(r'\S+:(\d+)\s+\S+:',row)] if m})
 return rec
if sys.argv[1]=="RU":
 names=["mnebyvpn-by-de-dns-meter.service"]
else:
 names=[x.split()[0] for x in run(["systemctl","list-units","--all","--type=service","--plain","--no-legend"]).splitlines() if re.search(r'by-de|belarus|(?:^|[-_])by(?:[-_]|$).*dns|dns.*(?:[-_])by(?:[-_.]|$)',x.split()[0],re.I)]
print(json.dumps({"side":sys.argv[1],"units":[audit(u) for u in names]},sort_keys=True))

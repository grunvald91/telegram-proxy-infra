import hashlib,json,os,pathlib,re,stat,subprocess,sys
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
  rec["tcp_listener_ports"]=sorted({int(m.group(1)) for row in run(["ss","-lntp"]).splitlines() if f'pid={pid},' in row for m in [re.search(r'\S+:(\d+)\s+\S+:',row)] if m})
 return rec
if sys.argv[1]=="RU":
 names=["mnebyvpn-by-de-dns-meter.service"]
else:
 names=[x.split()[0] for x in run(["systemctl","list-units","--all","--type=service","--plain","--no-legend"]).splitlines() if re.search(r'by-de|belarus|(?:^|[-_])by(?:[-_]|$).*dns|dns.*(?:[-_])by(?:[-_.]|$)',x.split()[0],re.I)]
print(json.dumps({"side":sys.argv[1],"units":[audit(u) for u in names]},sort_keys=True))

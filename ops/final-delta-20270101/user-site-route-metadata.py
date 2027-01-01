import json,re,subprocess,urllib.parse,os
from pathlib import Path
p=subprocess.run(["/usr/sbin/nginx","-T"],capture_output=True,text=True,timeout=25)
if p.returncode: print(json.dumps({"source":"ru188","config_test":False}));raise SystemExit(2)
# Metadata-only parser: ignore comments/auth headers/queries and retain explicit routing directives.
rows=[];current=None;location=None;depth=0;server_depth=0;location_depth=0
def safe_domain(v):return re.fullmatch(r"(?:\*\.)?[A-Za-z0-9_.-]{1,150}",v) is not None
def safe_path(v):return re.fullmatch(r"/[A-Za-z0-9_./@%+~$-]{0,250}",v) is not None and not re.search(r"[a-fA-F0-9]{32,}",v)
def upstream(v):
 try:
  if v.startswith("http://") or v.startswith("https://"):
   u=urllib.parse.urlsplit(v)
   if u.username or u.password or not u.hostname or not re.fullmatch(r"[A-Za-z0-9_.$:-]{1,150}",u.hostname):return None
   return u.scheme+"://"+u.netloc+(u.path if safe_path(u.path) else "")
  if re.fullmatch(r"http://unix:/[A-Za-z0-9_./-]+:",v):return v
 except Exception:pass
 return None
source=None
lines=[]
for raw in p.stdout.splitlines():
 if raw.strip().startswith("#"):lines.append(raw);continue
 # Preserve one-line location/return/proxy directives; never output unmatched tokens.
 lines.extend(re.split(r"(?<=[;{}])",raw))
for raw in lines:
 m=re.fullmatch(r"# configuration file (/[^:]{1,250}):",raw.strip())
 if m:source=m.group(1) if safe_path(m.group(1)) else None;continue
 line=raw.strip()
 if not line or line.startswith("#"):continue
 if line.startswith("server") and re.fullmatch(r"server\s*\{.*",line):
  current={"source_config":source,"server_names":[],"listen":[],"routes":[]};server_depth=depth+1;rows.append(current);location=None
 if current:
  loc=re.match(r"location\s+([^{};]+?)\s*\{",line)
  if loc:
   v=loc.group(1).strip()
   if re.fullmatch(r"(?:[=~^*]+\s+)?/[A-Za-z0-9_./@%+~$^*?()[\]|\\-]{0,200}",v) and not re.search(r"[a-fA-F0-9]{32,}",v):
    location={"location":v};current["routes"].append(location);location_depth=depth+1
   else:location=None
  m=re.match(r"(server_name|listen|root|alias|proxy_pass|fastcgi_pass|return)\s+(.+?);",line)
  if m:
   k,v=m.group(1),m.group(2).strip()
   if k=="server_name":current["server_names"] += [x for x in v.split() if safe_domain(x)]
   elif k=="listen":
    if re.fullmatch(r"[0-9A-Za-z_.:\[\] -]{1,80}",v):current["listen"].append(v)
   elif k in ("root","alias") and safe_path(v): (location if location is not None else current)[k]=v
   elif k=="proxy_pass":
    value=upstream(v)
    if value:(location if location is not None else current)[k]=value
   elif k=="fastcgi_pass" and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,120}",v):(location if location is not None else current)[k]=v
   elif k=="return":
    parts=v.split(maxsplit=1)
    if parts[0] in {"301","302","307","308"} and len(parts)==2:
     value=upstream(parts[1])
     if not value and safe_path(parts[1]):value=parts[1]
     if value:(location if location is not None else current)["redirect"]=[parts[0],value]
 depth+=line.count("{")-line.count("}")
 if location and depth<location_depth:location=None
 if current and depth<server_depth:current=None
rows=[x for x in rows if x["server_names"] and any(re.search(r"(?:bandbook\.site|servgo\.ru|mnebvpn\.site|mnebyvpn\.site|mnebydns|grunvald|elitles-sochi\.ru)$",h,re.I) or re.fullmatch(r"[A-Za-z0-9_.-]{1,100}\.site",h) for h in x["server_names"])]
print(json.dumps({"source":"ru188","config_test":True,"no_raw_config_printed":True,"no_mutation":True,"routes":rows},sort_keys=True))

ports={80,443,8443,8444,8790,8081,853,18081,1080,3128,8080,8088,8000,8090,8091}
p=subprocess.run(["/usr/bin/ss","-ltnpH"],capture_output=True,text=True,timeout=10)
listeners=[]
for line in p.stdout.splitlines():
 cols=line.split()
 if len(cols)<5:continue
 try:port=int(cols[3].rsplit(":",1)[1])
 except Exception:continue
 if port not in ports:continue
 for num in set(re.findall(r"pid=([0-9]+)",line)):
  proc=Path("/proc")/num
  try:
   cwd=os.readlink(proc/"cwd");exe=Path(os.readlink(proc/"exe")).name
   cg=(proc/"cgroup").read_text()
   units=re.findall(r"/([A-Za-z0-9_.@-]+\.service)(?:/|$)",cg,re.M)
   listeners.append({"port":port,"working_directory":cwd if safe_path(cwd) else None,"executable_basename":exe if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}",exe) else None,"service_units":sorted(set(units))})
  except Exception:pass
print(json.dumps({"source":"ru188","listener_metadata_only":True,"listeners":listeners,"arguments_not_read":True},sort_keys=True))

unit="bandsongbook-sync.service"
raw=subprocess.run(["/usr/bin/systemctl","show","-p","ExecStart","--value",unit],capture_output=True,text=True,timeout=10).stdout
wd=subprocess.run(["/usr/bin/systemctl","show","-p","WorkingDirectory","--value",unit],capture_output=True,text=True,timeout=10).stdout.strip()
args=sorted(set(re.findall(r"(?:path=|argv\[\]=)(/[A-Za-z0-9_.@/-]{1,200})",raw)+re.findall(r"(?:^|\s)([A-Za-z0-9_.-]{1,100}\.py)(?:\s|;|$)",raw)))
bs=[]
for line in p.stdout.splitlines():
 cols=line.split()
 if len(cols)<5:continue
 try:port=int(cols[3].rsplit(":",1)[1])
 except Exception:continue
 for num in set(re.findall(r"pid=([0-9]+)",line)):
  try:
   if unit in (Path("/proc")/num/"cgroup").read_text():bs.append(port)
  except Exception:pass
streams=[]
ng=subprocess.run(["/usr/sbin/nginx","-T"],capture_output=True,text=True,timeout=25)
for line in ng.stdout.splitlines():
 m=re.fullmatch(r"\s*([A-Za-z0-9.*_-]{1,120}\.(?:site|ru|io))\s+(127\.0\.0\.1:[0-9]{1,5}|[A-Za-z0-9_-]{1,80});\s*",line)
 if m and re.search(r"bandbook|servgo|mneby|mnebvpn|grunvald",m.group(1),re.I):streams.append({"hostname":m.group(1),"upstream":m.group(2)})
print(json.dumps({"source":"ru188","bandsync_unit_metadata":{"unit":unit,"working_directory":wd,"program_paths_only":args,"listen_ports":sorted(set(bs))},"stream_sni_metadata":streams,"secret_values_printed":False},sort_keys=True))

import json,re,subprocess
from pathlib import Path
p=subprocess.run(["/usr/sbin/nginx","-T"],capture_output=True,text=True,timeout=25);assert p.returncode==0
# Only collect access control metadata, never raw values/header secrets.
selected=[];context="http";source=None;depth=0;server=None;location=None;sd=ld=0
lines=[]
for raw in p.stdout.splitlines():
 if raw.strip().startswith("#"):lines.append(raw);continue
 lines.extend(re.split(r"(?<=[;{}])",raw))
for raw in lines:
 line=raw.strip()
 m=re.fullmatch(r"# configuration file (/[^:]{1,250}):",line)
 if m:source=m.group(1) if re.fullmatch(r"/[A-Za-z0-9_.@/-]+",m.group(1)) else None;continue
 if not line or line.startswith("#"):continue
 if re.fullmatch(r"server\s*\{.*",line):
  server={"source":source,"names":[],"auth":[],"locations":[]};sd=depth+1;selected.append(server);location=None
 if server:
  m=re.match(r"server_name\s+(.+?);",line)
  if m:server["names"]+=[x for x in m.group(1).split() if x in {"bandbook.site","www.bandbook.site"}]
  m=re.match(r"location\s+([^{};]+?)\s*\{",line)
  if m:
   loc=m.group(1).strip();location={"location":loc if loc in {"/sync/","/audio/","/"} else "<other>","auth":[]};server["locations"].append(location);ld=depth+1
 m=re.match(r"(auth_basic|auth_basic_user_file|auth_request|auth_jwt|ssl_verify_client|satisfy|allow|deny|include|limit_req|limit_conn)\s+(.+?);",line)
 if m:
  k,v=m.groups();v=v.strip()
  if k=="auth_basic":v="off" if v=="off" else "enabled"
  elif k in {"auth_request","auth_jwt"}:v="off" if v=="off" else "configured"
  elif k in {"allow","deny"}:v=v if re.fullmatch(r"(?:all|[0-9a-fA-F:./]+|unix:)",v) else "configured"
  elif k in {"auth_basic_user_file","include"}:v=v if re.fullmatch(r"/?[A-Za-z0-9_./*-]{1,200}",v) else "configured"
  elif k in {"ssl_verify_client","satisfy"}:v=v if v in {"on","off","optional","optional_no_ca","all","any"} else "configured"
  else:v="configured"
  entry={"directive":k,"value":v,"source":source}
  if server:
   (location["auth"] if location is not None else server["auth"]).append(entry)
  elif source and (source=="/etc/nginx/nginx.conf" or "/conf.d/" in source):selected.append({"global_reference":entry})
 depth+=line.count("{")-line.count("}")
 if location and depth<ld:location=None
 if server and depth<sd:server=None
matches=[r for r in selected if r.get("names")]
globalrefs=[r["global_reference"] for r in selected if "global_reference" in r]
unit="bandsongbook-sync.service"
pid=subprocess.run(["/usr/bin/systemctl","show","-p","MainPID","--value",unit],capture_output=True,text=True,timeout=10).stdout.strip()
keys=[];mode=None
if pid.isdigit() and int(pid)>1:
 for item in (Path("/proc")/pid/"environ").read_bytes().split(b"\0"):
  k=item.partition(b"=")[0].decode("ascii","ignore")
  if k=="SYNC_AUTH_MODE":
   v=item.partition(b"=")[2].decode("ascii","ignore");mode=v if re.fullmatch(r"[A-Za-z0-9_-]{1,40}",v) else "non_enum_not_printed"
  if re.fullmatch(r"[A-Z][A-Z0-9_]{0,100}",k) and re.search(r"(?:AUTH|TOKEN|SECRET|TLS|SYNC|SIGN|GROUP|KEY|PROXY)",k):keys.append(k)
print(json.dumps({"source":"ru188","bandsync_auth_metadata_only":True,"server_matches":matches,"global_directive_references":globalrefs,"auth_relevant_env_key_names":sorted(set(keys)),"nonsecret_sync_auth_mode":mode,"no_values_printed":True},sort_keys=True))

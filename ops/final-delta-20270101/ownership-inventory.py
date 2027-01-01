#!/usr/bin/env python3
"""Read-only process ownership/data path metadata, never command arguments or env values."""
import argparse,json,re,subprocess,sys
from pathlib import Path
HOSTS={"servgo155":"155.212.162.47","ru188":"188.120.254.223","eunoia157":"157.22.203.28"}
FILTER=re.compile(r"(servgo|ai-growth|ai_growth|booking|mneby|telegram|telemt|mtproxy|mtproto|flight|sushef|elitles|dsh|eunoia|bandbook|bandsong|bot|mail|postfix|dovecot|nginx|caddy|xray|awg|wireguard|dns)",re.I)
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,100}")
PATH=re.compile(r"/(?:opt|srv|var/lib|var/mail|etc|root)/[A-Za-z0-9_.@/-]{1,200}")
def call(args,timeout=8):
 return subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=True).stdout.strip()
def approved_path(v):
 if not isinstance(v,str) or not PATH.fullmatch(v) or ".." in Path(v).parts or re.search(r"[0-9a-f]{24,}|[0-9]{12,}",v):return None
 return v
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",choices=sorted(HOSTS),required=True);a=p.parse_args()
 addresses={x.get("local") for i in json.loads(call(["/usr/sbin/ip","-j","-4","addr","show"])) for x in i.get("addr_info",[])}
 if HOSTS[a.source] not in addresses:raise RuntimeError("wrong source")
 units=[];containers=[];redis=[]
 try:
  for line in call(["/usr/bin/systemctl","list-units","--type=service","--state=running","--no-legend","--plain","--no-pager"]).splitlines():
   f=line.split()
   if not f or not NAME.fullmatch(f[0]) or not FILTER.search(f[0]) or re.search(r"[0-9a-f]{16,}|[0-9]{9,}",f[0]):continue
   u=f[0];work=approved_path(call(["/usr/bin/systemctl","show",u,"-p","WorkingDirectory","--value"]))
   envraw=call(["/usr/bin/systemctl","show",u,"-p","EnvironmentFiles","--value"])
   envpaths=[x for x in (approved_path(v) for v in re.findall(r"/[^\s()]+",envraw)) if x]
   units.append({"unit":u,"working_directory":work,"environment_file_paths":envpaths})
 except Exception:pass
 try:
  for c in call(["/usr/bin/docker","ps","--format","{{.Names}}"]).splitlines():
   if not NAME.fullmatch(c) or not FILTER.search(c) or re.search(r"[0-9a-f]{16,}|[0-9]{9,}",c):continue
   mounts=json.loads(call(["/usr/bin/docker","inspect","--format","{{json .Mounts}}",c]));rows=[]
   for m in mounts:
    src=approved_path(m.get("Source"));dst=m.get("Destination")
    if not isinstance(dst,str) or not re.fullmatch(r"/[A-Za-z0-9_.@/-]{1,200}",dst) or ".." in Path(dst).parts:continue
    v=m.get("Name");v=v if isinstance(v,str) and NAME.fullmatch(v) and not re.search(r"[0-9a-f]{24,}",v) else None
    rows.append({"type":m.get("Type"),"source_path":src,"volume":v,"destination":dst,"rw":bool(m.get("RW"))})
   containers.append({"container":c,"mounts":rows})
   if c=="eunoia-redis-1":
    try:
     n=call(["/usr/bin/docker","exec",c,"redis-cli","DBSIZE"])
     redis.append({"container":c,"db0_keys":int(n) if n.isdigit() else None})
    except Exception:redis.append({"container":c,"db0_keys":None,"unverified":True})
 except Exception:pass
 try:import cryptography;crypto=True
 except ImportError:crypto=False
 print(json.dumps({"source":a.source,"units":units,"containers":containers,"redis":redis,"python_cryptography_available":crypto,"secret_values_read":False,"no_mutation":True},sort_keys=True))
if __name__=="__main__":
 try:main()
 except Exception:print("OWNERSHIP_METADATA_BLOCKED",file=sys.stderr);sys.exit(2)

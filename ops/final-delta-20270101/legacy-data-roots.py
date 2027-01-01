#!/usr/bin/env python3
"""Read-only legacy application data/config path inventory, never read old code or print secret values."""
import argparse,datetime as dt,json,os,re,stat,subprocess,urllib.parse
from pathlib import Path
HOSTS={"servgo155":"155.212.162.47","ru188":"188.120.254.223","eunoia157":"157.22.203.28"}
ROOTS={"servgo155":["/opt/bandsongbook-sync","/root/cityservice_start_bot","/opt/id-bot","/root/mlm_bot","/opt/booking_bot"],"ru188":["/opt/bandsongbook-sync","/opt/dating_bot","/opt/flight_bot","/opt/mishkin-krd-bot","/opt/wb-ozon-avito-bot","/root/mnebyvpn-controller/config"],"eunoia157":["/srv/dsh-agent/.dsh","/srv/dsh-agent/state","/opt/eunoia/psiholog-v-karmane"]}
SKIP={".git","node_modules",".venv","venv","__pycache__",".cache","releases","build","dist","target",".next","logs"}
DATA_DIRS={"data","storage","uploads","media","attachments","files","db","database","databases","state","config","settings"}
CONFIG_NAMES={".env",".env.production",".env.local","settings.env","config.env","deployment.env","config.json","settings.json","config.yaml","config.yml","config.toml","settings.yaml","settings.yml","settings.toml"}
DB_KEYS={"DATABASE_URL","DB_URL","POSTGRES_URL","DB_NAME","POSTGRES_DB","DATABASE_NAME","DB_PATH","DATABASE_PATH","SQLITE_PATH","SQLITE_DB_PATH","DB_TYPE"}
def safe_path(p):
 s=str(p);return re.fullmatch(r"/[A-Za-z0-9_.@/-]{1,250}",s) and ".." not in p.parts and not re.search(r"[0-9a-f]{24,}|[0-9]{12,}",s)
def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat().replace("+00:00","Z")
def db_metadata(path,root):
 out=[]
 try:
  if path.stat().st_size>1024*1024:return out
  for line in path.read_text(errors="replace").splitlines():
   m=re.fullmatch(r"\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*",line)
   if not m or m.group(1) not in DB_KEYS:continue
   k,v=m.group(1),m.group(2).strip().strip("'\"")
   if k in {"DATABASE_URL","DB_URL","POSTGRES_URL"}:
    try:
     u=urllib.parse.urlsplit(v);scheme=u.scheme.lower()
     if scheme.startswith(("postgres","mysql")):
      name=urllib.parse.unquote(u.path.lstrip("/"));out.append({"key":k,"engine":scheme.split("+")[0],"database_name":name if re.fullmatch(r"[A-Za-z0-9_-]{1,80}",name) else None,"host_class":"loopback" if u.hostname in ("localhost","127.0.0.1","::1") else "other_not_printed"})
     elif scheme.startswith("sqlite"):
      raw=urllib.parse.unquote(u.path);q=Path(raw) if raw.startswith("/") else root/raw
      out.append({"key":k,"engine":"sqlite","path":str(q) if safe_path(q) else None})
    except Exception:pass
   elif k in {"DB_NAME","POSTGRES_DB","DATABASE_NAME"} and re.fullmatch(r"[A-Za-z0-9_-]{1,80}",v):out.append({"key":k,"database_name":v})
   elif k in {"DB_PATH","DATABASE_PATH","SQLITE_PATH","SQLITE_DB_PATH"}:
    q=Path(v) if v.startswith("/") else root/v
    if safe_path(q):out.append({"key":k,"path":str(q)})
   elif k=="DB_TYPE" and v.lower() in {"sqlite","postgres","postgresql","mysql"}:out.append({"key":k,"engine":v.lower()})
 except Exception:pass
 return out
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",choices=sorted(HOSTS),required=True);a=p.parse_args()
 run=subprocess.run(["/usr/sbin/ip","-j","-4","addr","show"],check=True,capture_output=True,text=True)
 ips={x.get("local") for i in json.loads(run.stdout) for x in i.get("addr_info",[])}
 if HOSTS[a.source] not in ips:raise RuntimeError("wrong source")
 result=[]
 for raw in ROOTS[a.source]:
  root=Path(raw);row={"working_directory":raw,"present":root.is_dir(),"config_files":[],"db_files":[],"data_directories":[],"bounded":False}
  if not root.is_dir() or root.is_symlink():result.append(row);continue
  seen=0
  for folder,dirs,files in os.walk(root,followlinks=False):
   base=Path(folder);rel=base.relative_to(root)
   if len(rel.parts)>=5:dirs[:]=[]
   else:dirs[:]=[d for d in dirs if d not in SKIP and not (base/d).is_symlink()]
   if 1<=len(rel.parts)<=3 and base.name.lower() in DATA_DIRS and safe_path(base):row["data_directories"].append(str(base))
   for name in files:
    q=base/name;seen+=1
    if seen>50000:row["bounded"]=True;break
    if not safe_path(q):continue
    try:st=q.lstat()
    except OSError:continue
    if not stat.S_ISREG(st.st_mode):continue
    if name in CONFIG_NAMES or (name.startswith(".env.") and len(name)<=40):
     info={"path":str(q),"bytes":st.st_size,"mtime_utc":stamp(st.st_mtime)}
     if name.endswith(".env") or name.startswith(".env"):info["db_association"]=db_metadata(q,root)
     row["config_files"].append(info)
    if q.suffix.lower() in {".db",".sqlite",".sqlite3"} or name.lower() in {"database","db","state"}:
     try:
      with q.open("rb") as f:sqlite=f.read(16)==b"SQLite format 3\x00"
     except OSError:sqlite=False
     row["db_files"].append({"path":str(q),"bytes":st.st_size,"mtime_utc":stamp(st.st_mtime),"sqlite_magic":sqlite})
   if row["bounded"]:break
  result.append(row)
 print(json.dumps({"source":a.source,"roots":result,"secret_values_printed":False,"old_code_read":False,"no_mutation":True},sort_keys=True))
if __name__=="__main__":
 try:main()
 except Exception:print("LEGACY_DATA_ROOT_INVENTORY_BLOCKED");raise SystemExit(2)

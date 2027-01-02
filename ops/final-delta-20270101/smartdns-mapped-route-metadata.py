import collections,hashlib,json,os,pathlib,re,stat,subprocess,sys
P=pathlib.Path
def run(a):return subprocess.check_output(a,text=True,stderr=subprocess.DEVNULL,timeout=18)
def emit(k,v):print(json.dumps({"side":sys.argv[1],k:v},sort_keys=True))
def meta(p):
 try:
  s=p.lstat()
  if not stat.S_ISREG(s.st_mode) or s.st_size>5*1024**2:return None
  raw=p.read_bytes()
  return {"path":str(p),"sha256":hashlib.sha256(raw).hexdigest(),"size":s.st_size,"old_ru_ip_matches":raw.count(b"188.120.254.223"),"new_ru_ip_matches":raw.count(b"62.173.154.194"),"de_ip_matches":raw.count(b"89.125.90.101"),"known_host_matches":{x:raw.lower().count(x.encode()) for x in ("chatgpt.com","youtube.com","gemini.google.com")}}
 except OSError:return None
text=run(["nginx","-T"])
blocks=re.split(r'(?m)^# configuration file ([^\n]+):\n',text)
maps=[];listeners=[]
for i in range(1,len(blocks),2):
 p,raw=blocks[i:i+2]
 for m in re.finditer(r'(?ms)^\s*map\s+\$ssl_preread_server_name\s+\$(\w+)\s*\{(.*?)^\s*\}',raw):
  body=m.group(2);counts=collections.Counter();default=None;known={}
  for line in body.splitlines():
   z=re.search(r'\s+((?:[0-9]+\.){3}[0-9]+:[0-9]+|[A-Za-z0-9_.-]+)\s*;\s*$',line)
   if z:
    target=z.group(1);counts[target]+=1
    if re.match(r'\s*default\b',line):default=target
    for h in ("chatgpt.com","youtube.com","gemini.google.com"):
     if h in line:known[h]=target
  maps.append({"path":p,"map":m.group(1),"entries_by_backend":dict(counts),"default":default,"known_targets":known,"file":meta(P(p))})
 if re.search(r'(?m)^\s*listen\s+(?:[0-9.:\[\]]*:)?(?:443|853|8854|8858|18443)\b',raw):
  listeners.append({"path":p,"listen_ports":sorted(set(re.findall(r'(?m)^\s*listen\s+(?:[0-9.:\[\]]*:)?(443|853|8854|8858|18443)\b',raw)))})
emit("nginx_sni_maps",maps);emit("nginx_listener_files",listeners)
units=[]
for x in run(["systemctl","list-units","--all","--type=service","--plain","--no-legend"]).splitlines():
 name=x.split()[0]
 if not re.search(r'coredns|dnsdist|mnebydns.*(?:sni|dns|mapped|policy)|sniproxy',name,re.I):continue
 vals=dict(t.split("=",1) for t in run(["systemctl","show","--property=ActiveState,MainPID,FragmentPath",name]).splitlines());pid=int(vals["MainPID"])
 rec={"unit":name,"active":vals["ActiveState"],"unit_file":meta(P(vals["FragmentPath"])) if vals["FragmentPath"] else None}
 if pid:
  args=P(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
  paths=[]
  for a in args:
   p=a.decode(errors="replace")
   if re.fullmatch(r'/(?:etc|var/lib|opt|root)/[A-Za-z0-9_./+-]{1,250}',p) and '..' not in P(p).parts and re.search(r'Corefile|hosts|\.conf$|\.json$',p,re.I):
    q=meta(P(p))
    if q:paths.append(q)
  rec["configuration_metadata"]=paths
 units.append(rec)
emit("dns_units",units)
containers=[]
for n in run(["docker","ps","--format","{{.Names}}"]).splitlines():
 if not re.search(r'coredns|dnsdist|mnebydns|sniproxy',n,re.I):continue
 x=json.loads(run(["docker","inspect","--format","{{json .Mounts}}",n]))
 ms=[]
 for m in x:
  p=m.get("Source","")
  if re.fullmatch(r'/(?:etc|var/lib|opt|root)/[A-Za-z0-9_./+-]{1,250}',p) and '..' not in P(p).parts:
   q=meta(P(p))
   if q:ms.append(q)
 containers.append({"name":n,"file_mounts":ms})
emit("dns_container_config_metadata",containers)

import json,re,subprocess
p=subprocess.run(["/usr/sbin/nginx","-T"],capture_output=True,text=True,timeout=25)
if p.returncode: print("NGINX_CONFIG_TEST_FAILED");raise SystemExit(2)
rows=[];current=None;location=None;depth=0;sd=ld=0;source=None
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
  current={"config_path":source,"server_name":[],"listen":[],"routes":[]};sd=depth+1;rows.append(current);location=None
 if current:
  lm=re.match(r"location\s+([^{};]+?)\s*\{",line)
  if lm and re.fullmatch(r"[A-Za-z0-9_./@%+~$^*?()[\]|\\= -]{1,200}",lm.group(1).strip()):
   location={"location":lm.group(1).strip()};current["routes"].append(location);ld=depth+1
  m=re.match(r"(server_name|listen|ssl_certificate|ssl_certificate_key|proxy_pass|proxy_set_header|return)\s+(.+?);",line)
  if m:
   k,v=m.groups();v=v.strip()
   if k=="server_name":current[k]+=[a for a in v.split() if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",a)]
   elif k=="listen" and re.fullmatch(r"[0-9A-Za-z_.:\[\] -]{1,80}",v):current[k].append(v)
   elif k in {"ssl_certificate","ssl_certificate_key"} and re.fullmatch(r"/[A-Za-z0-9_./-]{1,250}",v):current[k]=v
   elif k=="proxy_pass" and re.fullmatch(r"https?://(?:127\.0\.0\.1|localhost|\[::1\]):[0-9]{1,5}(?:/[A-Za-z0-9_./-]*)?",v):(location if location is not None else current)[k]=v
   elif k=="proxy_set_header":
    h,_,vv=v.partition(" ")
    if h in {"Host","X-Real-IP","X-Forwarded-For","X-Forwarded-Proto","Upgrade","Connection","X-Forwarded-Host"} and re.fullmatch(r"[A-Za-z0-9_.$'\" -]{1,100}",vv.strip()):
     (location if location is not None else current).setdefault("headers",{})[h]=vv.strip()
   elif k=="return" and re.fullmatch(r"30[1278] https://(?:flight-profile\.bandbook\.site|\$host)\$request_uri",v):current[k]=v
 depth+=line.count("{")-line.count("}")
 if location and depth<ld:location=None
 if current and depth<sd:current=None
matches=[r for r in rows if "flight-profile.bandbook.site" in r["server_name"]]
print(json.dumps({"source":"ru188","flight_route_metadata_only":True,"routes":matches,"secret_values_printed":False},sort_keys=True))

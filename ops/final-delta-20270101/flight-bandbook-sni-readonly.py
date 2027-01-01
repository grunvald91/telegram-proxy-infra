#!/usr/bin/env python3
"""Read-only exact SNI map and bridge feasibility. Never output opaque paths or raw config."""
import hashlib,json,re,subprocess
from pathlib import Path
NAMES={"bandbook.site","www.bandbook.site","flight-profile.bandbook.site"}
OLD="127.0.0.1:8444";TARGET="62.173.154.194:443"
def digest(b):return hashlib.sha256(b).hexdigest()
p=subprocess.run(["/usr/sbin/nginx","-T"],capture_output=True,text=True,timeout=30,check=True)
# nginx -T emits individual config source boundaries; raw config stays in process.
sections={};current=None
for line in p.stdout.splitlines():
    match=re.fullmatch(r"# configuration file (/[^:\n]{1,250}):",line.strip())
    if match:current=match.group(1);sections[current]=[];continue
    if current:sections[current].append(line)
entries={};maps=[]
for path,lines in sections.items():
    inside=False;depth=0;var=None;rows=[];selected=[]
    for line in lines:
        if not inside:
            m=re.match(r"\s*map\s+\$ssl_preread_server_name\s+(\$[A-Za-z0-9_]+)\s*\{",line)
            if m:inside=True;depth=line.count("{")-line.count("}");var=m.group(1);rows=[];selected=[]
            continue
        m=re.fullmatch(r"\s*([A-Za-z0-9_.-]+)\s+([^ ;]+);\s*(?:#.*)?",line)
        if m:
            rows.append(m.group(1))
            if m.group(1) in NAMES:
                if m.group(1) in entries:raise RuntimeError("duplicate selected SNI")
                entries[m.group(1)]={"source":path,"old_upstream":m.group(2),"map_variable":var}
                selected.append(m.group(1))
        depth+=line.count("{")-line.count("}")
        if depth<=0:
            if selected:maps.append({"path":path,"variable":var,"entry_count":len(rows),"selected_count":len(selected)})
            inside=False
if set(entries)!=NAMES or any(e["old_upstream"]!=OLD for e in entries.values()):raise RuntimeError("unexpected selected SNI upstream")
if len(maps)!=1 or maps[0]["selected_count"]!=3:raise RuntimeError("unexpected map scope")
mapfile=Path(maps[0]["path"]);real=mapfile.resolve(strict=True);raw=real.read_bytes()
if len(raw)>1024*1024:raise RuntimeError("map source bound")
def proposed(names):
    out=raw;matched=set()
    for host in sorted(names):
        pattern=rb"(?m)^([ \t]*"+re.escape(host.encode())+rb"[ \t]+)"+re.escape(OLD.encode())+rb"([ \t]*;[^\r\n]*)$"
        out,n=re.subn(pattern,lambda m:m.group(1)+TARGET.encode()+m.group(2),out)
        if n!=1:raise RuntimeError("ambiguous map replacement")
        matched.add(host)
    return {"exact_names":sorted(matched),"original_sha256":digest(raw),"proposed_sha256":digest(out),"new_upstream":TARGET,"other_bytes_preserved":True}
# Identify stream server block associated with this map variable without printing other hostnames.
stream_listeners=[]
for path,lines in sections.items():
    inserver=False;depth=0;meta=None
    for line in lines:
        if not inserver and re.match(r"\s*server\s*\{",line):
            inserver=True;depth=0;meta={"file":path,"listen":[],"ssl_preread":False,"proxy_protocol_out":False,"map_used":False}
        if inserver:
            m=re.fullmatch(r"\s*listen\s+([A-Za-z0-9_.:\[\] -]{1,100});\s*(?:#.*)?",line)
            if m:meta["listen"].append(m.group(1))
            if re.fullmatch(r"\s*ssl_preread\s+on;\s*(?:#.*)?",line):meta["ssl_preread"]=True
            if re.fullmatch(r"\s*proxy_protocol\s+on;\s*(?:#.*)?",line):meta["proxy_protocol_out"]=True
            if re.fullmatch(r"\s*proxy_pass\s+"+re.escape(maps[0]["variable"])+r";\s*(?:#.*)?",line):meta["map_used"]=True
            depth+=line.count("{")-line.count("}")
            if depth<=0:
                if meta["map_used"]:stream_listeners.append(meta)
                inserver=False
# Exact old HTTP host config identifies possible VPN relay shared on BandBook SNI. Never output route path.
band=Path("/etc/nginx/sites-enabled/bandbook")
bandreal=band.resolve(strict=True);b=bandreal.read_bytes()
relay_count=len(re.findall(rb"proxy_pass\s+http://tproxy_ru_over_wireguard\s*;",b))
print(json.dumps({"read_only":True,"source":"ru188","nginx_config_test":True,"selected_map_entries":entries,"map_real_path":str(real),"map_sha256":digest(raw),"map_bytes":len(raw),"map_metadata":maps[0],"stream_listener_metadata":stream_listeners,"flight_only_proposal":proposed({"flight-profile.bandbook.site"}),"three_name_proposal":proposed(NAMES),"bandbook_shared_relay_configured":relay_count>0,"bandbook_shared_relay_match_count":relay_count,"bandbook_config_sha256":digest(b),"opaque_path_not_printed":True,"whole_bandbook_sni_bridge_approved":False},sort_keys=True))

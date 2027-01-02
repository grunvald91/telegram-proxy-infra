#!/usr/bin/env python3
"""Exact DE-only Smart DNS map transition; preserve old/new Xray routes during cache expiry."""
import hashlib,os,pathlib,plistlib,re,signal,socket,ssl,stat,struct,subprocess,time,json
P=pathlib.Path
OLD="188.120.254.223";NEW="62.173.154.194";UID="992"
CORE=P("/opt/mnebydns-dot/Corefile")
SELF=P("/etc/mnebydns/vpn-sni-selfroute/nginx.conf")
GUARD=P("/opt/mnebydns-maintenance/mnebydns_dns_policy_guard.py")
PROFILE=P("/var/www/cdn-servgo/mnebyvpn-dns.mobileconfig")
BACKUP=P("/root/mneby-smartdns-map-20270102")
HASHES={CORE:"56e2a206697ad13899a2617630dcf401f605c0eacd455e5e25d992fb084d201e",SELF:"04456155a4d450cba934c853d2de8875727d1c2273a491016e1d869a292954b1",GUARD:"0dcec7191ace4b088eb64f2abfb839994e72b26c91886ec75955a3dccf28e11e",PROFILE:"051d2dcbb6a32119b9380850d79102033909855e7276ad5df901000655e01725"}
UNIT=P("/etc/systemd/system/mnebydns-new-planeta-selfroute.service")
HELPER=P("/usr/local/sbin/mnebydns-new-planeta-selfroute")
OWNED=("bandbook.site","www.bandbook.site","flight-profile.bandbook.site")
def req(x,m):
 if not x:raise RuntimeError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(a,ok=True):return subprocess.run(a,text=True,capture_output=True,check=ok,timeout=20)
def replace(p,b):
 st=p.stat()
 tmp=p.with_name(p.name+".mneby-map-20270102.tmp")
 with tmp.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 os.chown(tmp,st.st_uid,st.st_gid);os.chmod(tmp,stat.S_IMODE(st.st_mode))
 os.replace(tmp,p)
def readn(s,n):
 r=b""
 while len(r)<n:
  x=s.recv(n-len(r));req(x,"dns EOF");r+=x
 return r
def qname(n):return b"".join(bytes([len(x)])+x.encode() for x in n.split("."))+b"\0"
def skipname(b,i):
 while i<len(b):
  l=b[i]
  if l&192==192:return i+2
  if l==0:return i+1
  i+=l+1
 raise RuntimeError("DNS name")
def dns(host):
 q=struct.pack("!HHHHHH",41293,0x100,1,0,0,0)+qname(host)+struct.pack("!HH",1,1)
 with socket.create_connection(("127.0.0.1",8854),5) as t:
  with ssl.create_default_context().wrap_socket(t,server_hostname="dns.mnebyvpn.site") as s:
   s.settimeout(7);s.sendall(struct.pack("!H",len(q))+q);r=readn(s,struct.unpack("!H",readn(s,2))[0])
 req(len(r)>=12,"DNS header")
 ident,flags,qd,an,ns,ar=struct.unpack("!HHHHHH",r[:12]);req(ident==41293 and flags&15==0 and qd==1,"DNS response")
 i=skipname(r,12)+4;out=[]
 for _ in range(an):
  i=skipname(r,i);typ,cls,ttl,n=struct.unpack("!HHIH",r[i:i+10]);i+=10
  if typ==1 and cls==1 and n==4:out.append(socket.inet_ntoa(r[i:i+4]))
  i+=n
 return out
def route_hup():
 pid=int(run(["systemctl","show","mnebydns-vpn-sni-selfroute-20261127.service","-p","MainPID","--value"]).stdout.strip())
 req(pid>1 and str(SELF).encode() in P(f"/proc/{pid}/cmdline").read_bytes(),"unexpected selfroute master")
 os.kill(pid,signal.SIGHUP);time.sleep(2)
 req(run(["systemctl","is-active","mnebydns-vpn-sni-selfroute-20261127.service"]).stdout.strip()=="active","selfroute inactive")
def iptrule(ip,port,dest):
 return ["-d",ip+"/32","-p","tcp","--dport",str(port),"-m","owner","--uid-owner",UID,"-j","REDIRECT","--to-ports",str(dest)]
def check_rule(ip,port,dest):
 return run(["iptables","-w","-t","nat","-C","OUTPUT"]+iptrule(ip,port,dest),False).returncode==0
def https_probe(h,ip=NEW):
 with socket.create_connection((ip,443),8) as t:
  with ssl.create_default_context().wrap_socket(t,server_hostname=h) as s:
   s.settimeout(10);s.sendall(("GET / HTTP/1.1\r\nHost: "+h+"\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n").encode())
   b=b""
   while b"\r\n" not in b and len(b)<512:
    x=s.recv(512);req(x,"HTTPS no response");b+=x
   return int(b.split(b" ",2)[1])
def profile_addresses(v):
 if isinstance(v,dict):
  for k,w in v.items():
   if k=="ServerAddresses":yield w
   else:yield from profile_addresses(w)
 elif isinstance(v,list):
  for w in v:yield from profile_addresses(w)
def on_term(*_):raise RuntimeError("operator timeout")
signal.signal(signal.SIGTERM,on_term)
def main():
 req(os.geteuid()==0 and not BACKUP.exists() and not UNIT.exists() and not HELPER.exists(),"fresh exact stage required")
 raw={p:p.read_bytes() for p in HASHES}
 for p,h in HASHES.items():req(sha(raw[p])==h,"source drift: "+p.name)
 req(run(["id","-u","mnebyvpn-xray"]).stdout.strip()==UID,"xray uid drift")
 for p,d in ((443,18443),(853,8854)):
  req(check_rule(OLD,p,d) and not check_rule(NEW,p,d),"old/new rule baseline drift")
 controls=("chatgpt.com","www.youtube.com","gemini.google.com")
 for h in controls:req(dns(h)==[OLD],"baseline mapped DNS mismatch")
 ordinary=dns("example.org");req(ordinary and OLD not in ordinary and NEW not in ordinary,"ordinary DNS baseline")
 for h in controls:req(https_probe(h)==200,"new mapped TLS not active")
 for h in OWNED:req(https_probe(h)==200,"new owned web not active")
 pattern=rb'(?m)^([ \t]*answer "[^"\r\n]+ IN A )'+re.escape(OLD.encode())+rb'("[ \t]*)$'
 cnew,count=re.subn(pattern,lambda m:m.group(1)+NEW.encode()+m.group(2),raw[CORE])
 print("EXACT_MAPPED_ANSWER_MATCHES",count,"ALL_OLD_IP_MENTIONS",raw[CORE].count(OLD.encode()),flush=True)
 req(count==845 and raw[CORE].count(OLD.encode())==845,"exact mapped count drift")
 req(cnew.count(NEW.encode())==845 and OLD.encode() not in cnew,"new map count drift")
 g1=('PIN = "'+OLD+'"').encode();g2=g1.replace(OLD.encode(),NEW.encode())
 req(raw[GUARD].count(g1)==1 and raw[GUARD].count(OLD.encode())==1,"guard pin drift")
 gnew=raw[GUARD].replace(g1,g2);compile(gnew,str(GUARD),"exec")
 snew=raw[SELF]
 for h in OWNED:
  pattern=rb"(?m)^(\s*"+re.escape(h.encode())+rb"\s+)"+re.escape((OLD+":443;").encode())+rb"$"
  snew,count=re.subn(pattern,lambda m:m.group(1)+(NEW+":443;").encode(),snew);req(count==1,"owned host route drift")
 req(snew.count(OLD.encode())==2 and snew.count(NEW.encode())==3,"site split drift")
 req(list(profile_addresses(plistlib.loads(raw[PROFILE])))==[[OLD]],"profile address drift")
 pn=raw[PROFILE].replace(OLD.encode(),NEW.encode())
 req(raw[PROFILE].count(OLD.encode())==1 and list(profile_addresses(plistlib.loads(pn)))==[[NEW]],"profile replacement mismatch")
 BACKUP.mkdir(mode=0o700);os.umask(0o077)
 for p,b in raw.items():(BACKUP/(p.name+".original")).write_bytes(b)
 (BACKUP/"nginx-held.conf").write_bytes(snew)
 run(["nginx","-t","-c",str(BACKUP/"nginx-held.conf")])
 # Exact source-controlled helper (no old executable copied); service owns only two new rules.
 helper='''#!/bin/sh
set -eu
case "$1" in
 start)
  test "$(id -u mnebyvpn-xray)" = 992
  for pair in 443:18443 853:8854; do
   port=\${pair%:*}; dest=\${pair#*:}
   /usr/sbin/iptables -w -t nat -C OUTPUT -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest" 2>/dev/null || /usr/sbin/iptables -w -t nat -I OUTPUT 1 -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest"
  done
  ;;
 stop)
  for pair in 443:18443 853:8854; do
   port=\${pair%:*}; dest=\${pair#*:}
   if /usr/sbin/iptables -w -t nat -C OUTPUT -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest" 2>/dev/null; then /usr/sbin/iptables -w -t nat -D OUTPUT -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest"; fi
  done
  ;;
 *) exit 2;;
esac
'''.replace("\\$","$")
 unit='''[Unit]
Description=MNEBY DNS new Planeta Xray selfroute (old route retained)
After=network-online.target mnebydns-vpn-sni-selfroute-20261127.service mnebydns-vpn-dot-selfroute-20261115.service mnebydns-dot.service
Wants=network-online.target
Requires=mnebydns-vpn-sni-selfroute-20261127.service mnebydns-vpn-dot-selfroute-20261115.service mnebydns-dot.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/mnebydns-new-planeta-selfroute start
ExecStop=/usr/local/sbin/mnebydns-new-planeta-selfroute stop

[Install]
WantedBy=multi-user.target
'''
 changed=[];created=False
 try:
  HELPER.write_text(helper);HELPER.chmod(0o700);UNIT.write_text(unit);UNIT.chmod(0o644);created=True
  run(["/bin/sh","-n",str(HELPER)]);run(["systemd-analyze","verify",str(UNIT)])
  run(["systemctl","daemon-reload"]);run(["systemctl","start",UNIT.name])
  for p,d in ((443,18443),(853,8854)):req(check_rule(OLD,p,d) and check_rule(NEW,p,d),"coexistence failed")
  replace(SELF,snew);changed.append(SELF);route_hup()
  replace(GUARD,gnew);changed.append(GUARD)
  replace(CORE,cnew);changed.append(CORE)
  # CoreDNS reload plugin should re-read without stopping the public process.
  for i in range(36):
   time.sleep(2)
   try:
    if all(dns(h)==[NEW] for h in controls):break
   except Exception:pass
  else:raise RuntimeError("new DNS not confirmed")
  req(dns("example.org") and OLD not in dns("example.org") and NEW not in dns("example.org"),"ordinary DNS changed")
  for h in controls:req(https_probe(h)==200,"mapped HTTPS after rewrite")
  replace(PROFILE,pn);changed.append(PROFILE)
  run(["systemctl","enable",UNIT.name])
  print("DE_MAP_845_NEW_DNS_AND_HTTPS_PASS",flush=True)
  print("DE_SELFROUTE_OLD_NEW_COEXISTENCE_AND_PROFILE_PASS",flush=True)
  print(json.dumps({str(p):sha(p.read_bytes()) for p in HASHES},sort_keys=True),flush=True)
 except BaseException:
  for p in reversed(changed):replace(p,raw[p])
  if SELF in changed:
   try:route_hup()
   except Exception:pass
  if created:
   run(["systemctl","disable","--now",UNIT.name],False)
   run([str(HELPER),"stop"],False)
   UNIT.unlink(missing_ok=True);HELPER.unlink(missing_ok=True)
   run(["systemctl","daemon-reload"],False)
  ok=all(sha(p.read_bytes())==h for p,h in HASHES.items()) and all(check_rule(OLD,p,d) and not check_rule(NEW,p,d) for p,d in ((443,18443),(853,8854)))
  if CORE in changed:
   for _ in range(30):
    try:
     if all(dns(h)==[OLD] for h in controls):break
    except Exception:pass
    time.sleep(2)
   else:ok=False
  print("DE_MAP_ROLLBACK_VERIFIED",ok,flush=True)
  raise
main()

 cnew,count=re.subn(pattern,lambda m:m.group(1)+NEW.encode()+m.group(2),raw[CORE])
 print("EXACT_MAPPED_ANSWER_MATCHES",count,"ALL_OLD_IP_MENTIONS",raw[CORE].count(OLD.encode()),flush=True)
 req(count==845 and raw[CORE].count(OLD.encode())==845,"exact mapped count drift")
 req(cnew.count(NEW.encode())==845 and OLD.encode() not in cnew,"new map count drift")
 g1=('PIN = "'+OLD+'"').encode();g2=g1.replace(OLD.encode(),NEW.encode())
 req(raw[GUARD].count(g1)==1 and raw[GUARD].count(OLD.encode())==1,"guard pin drift")
 gnew=raw[GUARD].replace(g1,g2);compile(gnew,str(GUARD),"exec")
 snew=raw[SELF]
 for h in OWNED:
  pattern=rb"(?m)^(\s*"+re.escape(h.encode())+rb"\s+)"+re.escape((OLD+":443;").encode())+rb"$"
  snew,count=re.subn(pattern,lambda m:m.group(1)+(NEW+":443;").encode(),snew);req(count==1,"owned host route drift")
 req(snew.count(OLD.encode())==2 and snew.count(NEW.encode())==3,"site split drift")
 req(list(profile_addresses(plistlib.loads(raw[PROFILE])))==[[OLD]],"profile address drift")
 pn=raw[PROFILE].replace(OLD.encode(),NEW.encode())
 req(raw[PROFILE].count(OLD.encode())==1 and list(profile_addresses(plistlib.loads(pn)))==[[NEW]],"profile replacement mismatch")
 BACKUP.mkdir(mode=0o700);os.umask(0o077)
 for p,b in raw.items():(BACKUP/(p.name+".original")).write_bytes(b)
 (BACKUP/"nginx-held.conf").write_bytes(snew)
 run(["nginx","-t","-c",str(BACKUP/"nginx-held.conf")])
 # Exact source-controlled helper (no old executable copied); service owns only two new rules.
 helper='''#!/bin/sh
set -eu
case "$1" in
 start)
  test "$(id -u mnebyvpn-xray)" = 992
  for pair in 443:18443 853:8854; do
   port=\${pair%:*}; dest=\${pair#*:}
   /usr/sbin/iptables -w -t nat -C OUTPUT -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest" 2>/dev/null || /usr/sbin/iptables -w -t nat -I OUTPUT 1 -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest"
  done
  ;;
 stop)
  for pair in 443:18443 853:8854; do
   port=\${pair%:*}; dest=\${pair#*:}
   if /usr/sbin/iptables -w -t nat -C OUTPUT -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest" 2>/dev/null; then /usr/sbin/iptables -w -t nat -D OUTPUT -d 62.173.154.194/32 -p tcp --dport "$port" -m owner --uid-owner 992 -j REDIRECT --to-ports "$dest"; fi
  done
  ;;
 *) exit 2;;
esac
'''.replace("\\$","$")
 unit='''[Unit]
Description=MNEBY DNS new Planeta Xray selfroute (old route retained)
After=network-online.target mnebydns-vpn-sni-selfroute-20261127.service mnebydns-vpn-dot-selfroute-20261115.service mnebydns-dot.service
Wants=network-online.target
Requires=mnebydns-vpn-sni-selfroute-20261127.service mnebydns-vpn-dot-selfroute-20261115.service mnebydns-dot.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/mnebydns-new-planeta-selfroute start
ExecStop=/usr/local/sbin/mnebydns-new-planeta-selfroute stop

[Install]
WantedBy=multi-user.target
'''
 changed=[];created=False
 try:
  HELPER.write_text(helper);HELPER.chmod(0o700);UNIT.write_text(unit);UNIT.chmod(0o644);created=True
  run(["/bin/sh","-n",str(HELPER)]);run(["systemd-analyze","verify",str(UNIT)])
  run(["systemctl","daemon-reload"]);run(["systemctl","start",UNIT.name])
  for p,d in ((443,18443),(853,8854)):req(check_rule(OLD,p,d) and check_rule(NEW,p,d),"coexistence failed")
  replace(SELF,snew);changed.append(SELF);route_hup()
  replace(GUARD,gnew);changed.append(GUARD)
  replace(CORE,cnew);changed.append(CORE)
  # CoreDNS reload plugin should re-read without stopping the public process.
  for i in range(36):
   time.sleep(2)
   try:
    if all(dns(h)==[NEW] for h in controls):break
   except Exception:pass
  else:raise RuntimeError("new DNS not confirmed")
  req(dns("example.org") and OLD not in dns("example.org") and NEW not in dns("example.org"),"ordinary DNS changed")
  for h in controls:req(https_probe(h)==200,"mapped HTTPS after rewrite")
  replace(PROFILE,pn);changed.append(PROFILE)
  run(["systemctl","enable",UNIT.name])
  print("DE_MAP_845_NEW_DNS_AND_HTTPS_PASS",flush=True)
  print("DE_SELFROUTE_OLD_NEW_COEXISTENCE_AND_PROFILE_PASS",flush=True)
  print(json.dumps({str(p):sha(p.read_bytes()) for p in HASHES},sort_keys=True),flush=True)
 except BaseException:
  for p in reversed(changed):replace(p,raw[p])
  if SELF in changed:
   try:route_hup()
   except Exception:pass
  if created:
   run(["systemctl","disable","--now",UNIT.name],False)
   run([str(HELPER),"stop"],False)
   UNIT.unlink(missing_ok=True);HELPER.unlink(missing_ok=True)
   run(["systemctl","daemon-reload"],False)
  ok=all(sha(p.read_bytes())==h for p,h in HASHES.items()) and all(check_rule(OLD,p,d) and not check_rule(NEW,p,d) for p,d in ((443,18443),(853,8854)))
  if CORE in changed:
   for _ in range(30):
    try:
     if all(dns(h)==[OLD] for h in controls):break
    except Exception:pass
    time.sleep(2)
   else:ok=False
  print("DE_MAP_ROLLBACK_VERIFIED",ok,flush=True)
  raise
main()

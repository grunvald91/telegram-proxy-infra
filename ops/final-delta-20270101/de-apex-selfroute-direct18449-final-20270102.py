#!/usr/bin/env python3
"""Exact DE apex cached selfroute correction. Keeps old/new UID NAT rules unchanged."""
import pathlib,hashlib,re,os,stat,socket,ssl,subprocess,signal,time,json
P=pathlib.Path
CONF=P("/etc/mnebydns/vpn-sni-selfroute/nginx.conf")
BASE=P("/root/mneby-smartdns-apex-selfroute-direct18449-final-20270102")
EXPECTED="7eb70c1371e5555f53771c9c4fe89dc19b078889b609f4b469bca42e28ceceab"
OLD="188.120.254.223";NEW="62.173.154.194"
HOSTS={"mnebyvpn.site":200,"www.mnebyvpn.site":301,"bandbook.site":200,"chatgpt.com":200}
def req(v,m):
 if not v:raise RuntimeError(m)
def run(a,check=True):return subprocess.run(a,capture_output=True,text=True,check=check,timeout=20)
def sha(b):return hashlib.sha256(b).hexdigest()
def atomic(data):
 st=CONF.stat();tmp=CONF.with_name(CONF.name+".apex-20270102.tmp")
 with tmp.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
 os.chmod(tmp,stat.S_IMODE(st.st_mode));os.chown(tmp,st.st_uid,st.st_gid);os.replace(tmp,CONF)
def reload():
 pid=int(run(["systemctl","show","mnebydns-vpn-sni-selfroute-20261127.service","-p","MainPID","--value"]).stdout.strip())
 req(pid>1 and str(CONF).encode() in P(f"/proc/{pid}/cmdline").read_bytes(),"selfroute master mismatch")
 os.kill(pid,signal.SIGHUP);time.sleep(2)
 req(run(["systemctl","is-active","mnebydns-vpn-sni-selfroute-20261127.service"]).stdout.strip()=="active","selfroute service not active")
CLIENT='''import sys,socket,ssl
h,ip,port=sys.argv[1],sys.argv[2],int(sys.argv[3])
with socket.create_connection((ip,port),5) as t:
 with ssl.create_default_context().wrap_socket(t,server_hostname=h) as s:
  s.settimeout(8);s.sendall(("GET / HTTP/1.1\\r\\nHost: "+h+"\\r\\nConnection: close\\r\\nUser-Agent: Mozilla/5.0\\r\\n\\r\\n").encode())
  b=b""
  while b"\\r\\n" not in b and len(b)<512:
   chunk=s.recv(512)
   if not chunk:raise RuntimeError("EOF")
   b+=chunk
  print(int(b.split(b" ",2)[1]))'''
def probe(h,ip,port,uid=False):
 a=["python3","-c",CLIENT,h,ip,str(port)]
 if uid:a=["runuser","-u","mnebyvpn-xray","--"]+a
 return int(run(a).stdout.strip())
def routes_unchanged():
 req(run(["id","-u","mnebyvpn-xray"]).stdout.strip()=="992","UID drift")
 for ip in (OLD,NEW):
  for port,dst in ((443,18443),(853,8854)):
   req(run(["iptables","-w","-t","nat","-C","OUTPUT","-d",ip+"/32","-p","tcp","--dport",str(port),"-m","owner","--uid-owner","992","-j","REDIRECT","--to-ports",str(dst)],False).returncode==0,"route rule drift")
def on_term(*_):raise RuntimeError("bounded timeout")
signal.signal(signal.SIGTERM,on_term)
def main():
 req(os.geteuid()==0 and not BASE.exists(),"fresh stage required")
 raw=CONF.read_bytes();req(sha(raw)==EXPECTED,"selfroute hash drift")
 routes_unchanged()
 for _ in range(3):
  for h in ("mnebyvpn.site","www.mnebyvpn.site"):
   for port in (443,18449):
    got=probe(h,"127.0.0.1",port);print("APEX_BASELINE",h,port,got,flush=True);req(got==HOSTS[h],"local DE apex not healthy")
 new=raw
 for h in ("mnebyvpn.site","www.mnebyvpn.site"):
  pattern=rb"(?m)^([ \t]*"+re.escape(h.encode())+rb"[ \t]+)"+re.escape((OLD+":443;").encode())+rb"([ \t]*)$"
  new,count=re.subn(pattern,lambda m:m.group(1)+b"127.0.0.1:18449;"+m.group(2),new)
  req(count==1,"exact apex line mismatch")
 req(raw.count(OLD.encode())==2 and new.count(OLD.encode())==0 and new.count(NEW.encode())==3,"unexpected upstream rewrite")
 os.umask(0o077);BASE.mkdir(mode=0o700);(BASE/"original.conf").write_bytes(raw);(BASE/"held.conf").write_bytes(new)
 run(["nginx","-t","-c",str(BASE/"held.conf")])
 changed=False
 try:
  atomic(new);changed=True;reload()
  for h,want in HOSTS.items():
   got=probe(h,"127.0.0.1",18443);print("APEX_SELFROUTE",h,got,flush=True);req(got==want,"actual selfroute TLS/status mismatch")
  for ip in (OLD,NEW):
   for h in ("mnebyvpn.site","www.mnebyvpn.site"):
    got=probe(h,ip,443,uid=True);print("APEX_UID_ROUTE",ip,h,got,flush=True);req(got==HOSTS[h],"actual Xray UID old/new route mismatch")
  routes_unchanged()
  print("DE_APEX_LOCAL_SELFROUTE_OLD_NEW_PASS",sha(CONF.read_bytes()),flush=True)
 except BaseException:
  if changed:atomic(raw);reload()
  req(sha(CONF.read_bytes())==EXPECTED,"rollback hash mismatch")
  routes_unchanged();print("DE_APEX_SELFROUTE_ROLLBACK_PASS",flush=True);raise
main()

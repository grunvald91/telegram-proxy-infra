#!/usr/bin/env python3
import datetime as dt,hashlib,importlib.util,ipaddress,json,os,pathlib,secrets,socket,ssl,stat,struct,subprocess,sys,time
HERE=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("renderer",HERE/"render-mneby-de-dot-bridge.py");r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
OLD="188.120.254.223";NEW="62.173.154.194";P=pathlib.Path("/etc/nginx/streams.d/01-mtproxy-stdports.conf")
SHA="6f93b2ae6ba4d69838c88aab890e4abff11548b0412b144978b516bab40b26a4"
def sh(*a):return subprocess.check_output(a,stderr=subprocess.DEVNULL,timeout=20).decode().strip()
def rd(c,n):
 b=b""
 while len(b)<n:
  x=c.recv(n-len(b))
  if not x:raise EOFError("DNS frame closed")
  b+=x
 return b
def query(ip,host,name):
 with socket.create_connection((ip,853),timeout=8) as raw,ssl.create_default_context().wrap_socket(raw,server_hostname=host) as c:
  msg=struct.pack("!HHHHHH",0x5137,0x100,1,0,0,0)+b"".join(bytes([len(x)])+x.encode() for x in name.split("."))+b"\0"+struct.pack("!HH",1,1)
  c.sendall(struct.pack("!H",len(msg))+msg);b=rd(c,struct.unpack("!H",rd(c,2))[0])
  h=struct.unpack("!HHHHHH",b[:12]);assert h[0]==0x5137
  pos=12
  while b[pos]:pos+=1+b[pos]
  pos+=5;ips=[]
  for _ in range(h[3]):
   if b[pos]&0xc0==0xc0:pos+=2
   else:
    while b[pos]:pos+=1+b[pos]
    pos+=1
   typ,cl,ttl,sz=struct.unpack("!HHIH",b[pos:pos+10]);pos+=10
   if typ==1 and sz==4:ips.append(str(ipaddress.IPv4Address(b[pos:pos+4])))
   pos+=sz
  return h[1]&15,ips
def prove(ip):
 c,a=query(ip,"dns.mnebyvpn.site","example.org");assert c==0 and a
 c,a=query(ip,"dns.mnebyvpn.site","chatgpt.com");assert c==0 and a and set(a)<={OLD,NEW}
 label=secrets.token_hex(6)+".dns.mnebyvpn.site"
 try:
  c,a=query(ip,label,"chatgpt.com");assert c in (2,3,5) and not a
 except (ssl.SSLError,ConnectionResetError,TimeoutError,EOFError):pass
def put(p,b,st):
 t=p.with_name("."+p.name+".mneby-cached-new");assert not t.exists()
 fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 os.chown(t,st.st_uid,st.st_gid);os.chmod(t,stat.S_IMODE(st.st_mode));os.replace(t,p)
def main():
 os.umask(0o077)
 assert os.geteuid()==0 and OLD in sh("ip","-o","-4","addr","show")
 gate=HERE/"RU188-CACHED-DOT-APPROVED.json";assert gate.stat().st_uid==0 and gate.stat().st_mode&0o077==0
 g=json.loads(gate.read_text());assert set(g)=={"schema_version","source","approved_at","operator_approved","target_doT_external_verified","target_personal_verified","old_writers_fenced","expected_sha256"} and g["schema_version"]==1 and g["source"]=="ru188" and g["expected_sha256"]==SHA
 assert all(g[k] is True for k in ("operator_approved","target_doT_external_verified","target_personal_verified","old_writers_fenced"))
 assert -30<=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g["approved_at"].replace("Z","+00:00"))).total_seconds()<=900
 st=P.lstat();assert stat.S_ISREG(st.st_mode) and st.st_uid==0
 old=P.read_bytes();new=r.old_cached(old,SHA).encode()
 prove(NEW);print("NEW_DOT_FROM_RU188_DIRECT_PASS",flush=True)
 backup=HERE/"01-mtproxy-stdports.conf.original"
 with backup.open("xb") as f:f.write(old);f.flush();os.fsync(f.fileno())
 assert sh("systemctl","is-active","nginx")=="active"
 try:
  put(P,new,st);sh("nginx","-t");sh("systemctl","reload","nginx");time.sleep(2)
  prove(OLD)
  assert hashlib.sha256(P.read_bytes()).hexdigest()==hashlib.sha256(new).hexdigest()
  print(json.dumps({"cached_old_dot_bridge":"PASS","two_exact_sni_routes":True,"telegram_fallback_unchanged":True,"old_app_writers_not_started":True,"new_config_sha256":hashlib.sha256(new).hexdigest()}),flush=True)
 except BaseException:
  put(P,old,st);sh("nginx","-t");sh("systemctl","reload","nginx");print("CACHED_DOT_ROLLED_BACK",flush=True);raise
if __name__=="__main__":
 try:main()
 except Exception as e:print("CACHED_DOT_BLOCKED:"+type(e).__name__,file=sys.stderr);sys.exit(2)

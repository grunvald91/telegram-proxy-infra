#!/usr/bin/env python3
"""Render ONLY Germany/BY DoT SNI stream config; no filesystem mutation except explicit output.
Never route unknown names, FI, or unverified Telegram proxy to a DNS backend.
"""
import argparse,hashlib,pathlib,re,sys
BASE="dns.mnebyvpn.site"
PERSONAL='"~*^[a-z0-9]{12}[.]dns[.]mnebyvpn[.]site$"'
OLD_MAP=re.compile(r"(?ms)^([ \t]*map[ \t]+\$ssl_preread_server_name[ \t]+\$mnebydns_ru853_target[ \t]*\{.*?\n[ \t]*\})")
def req(x,m):
 if not x:raise RuntimeError(m)
def target(mode):
 req(mode in ("canary","public"),"invalid target mode")
 bind="127.0.0.1:18543" if mode=="canary" else "62.173.154.194:853"
 return f"""# Exact DE-only DoT, raw TLS preserved; unrecognized SNI fails closed.
map $ssl_preread_server_name $mneby_de_only_853_target {{
    {BASE} 127.0.0.1:19853;
    {PERSONAL} 127.0.0.1:8858;
    default 127.0.0.1:1;
}}
server {{
    listen {bind} so_keepalive=30s:10s:3;
    ssl_preread on;
    proxy_pass $mneby_de_only_853_target;
    proxy_connect_timeout 6s;
    proxy_timeout 1h;
    proxy_socket_keepalive on;
    tcp_nodelay on;
}}
"""
def old_cached(raw,expected):
 req(re.fullmatch(r"[0-9a-f]{64}",expected) and hashlib.sha256(raw).hexdigest()==expected,"exact old config SHA mismatch")
 s=raw.decode("utf8");maps=OLD_MAP.findall(s);req(len(maps)==1,"old map identity drift");old=maps[0]
 req(old.count("default s1_mtproxy;")==1,"old Telegram fallback identity drift")
 a=re.compile(r"(?m)^([ \t]*dns[.]mnebyvpn[.]site[ \t]+)10[.]66[.]77[.]1:8854([ \t]*;[ \t]*)$")
 b=re.compile(r'(?m)^([ \t]*"~\*\^\[a-z0-9\]\{12\}\[\.\]dns\[\.\]mnebyvpn\[\.\]site\$"[ \t]+)10[.]66[.]77[.]2:8858([ \t]*;[ \t]*)$')
 new,na=a.subn(r"\g<1>62.173.154.194:853\g<2>",old)
 new,nb=b.subn(r"\g<1>62.173.154.194:853\g<2>",new)
 req(na==nb==1,"old DNS SNI exact backend drift")
 result=s.replace(old,new,1);a=s.splitlines();b=result.splitlines()
 req(len(a)==len(b) and sum(x!=y for x,y in zip(a,b))==2 and result.count("default s1_mtproxy;")==s.count("default s1_mtproxy;"),"unrelated route drift")
 return result
def fixture():
 old=f"""map $ssl_preread_server_name $mnebydns_ru853_target {{
    {BASE} 10.66.77.1:8854;
    {PERSONAL} 10.66.77.2:8858;
    default s1_mtproxy;
}}
server {{ listen 993; proxy_pass s1_mtproxy; }}
server {{ listen 995; proxy_pass s1_mtproxy; }}
server {{ listen 465; proxy_pass s1_mtproxy; }}
server {{ listen 853; ssl_preread on; proxy_pass $mnebydns_ru853_target; }}
""".encode()
 new=old_cached(old,hashlib.sha256(old).hexdigest())
 assert new.count("62.173.154.194:853")==2 and "default s1_mtproxy;" in new and "listen 993;" in new
 for altered in (old.replace(b"8858",b"8856"),old.replace(b"default s1_mtproxy;",b"default other;")):
  try:old_cached(altered,hashlib.sha256(altered).hexdigest())
  except RuntimeError:continue
  raise AssertionError("unsafe drift accepted")
 assert "127.0.0.1:18543" in target("canary") and "62.173.154.194:853" in target("public") and "default 127.0.0.1:1" in target("public")
 print("DE_ONLY_DOT_BRIDGE_FIXTURE_PASS")
def main():
 p=argparse.ArgumentParser();p.add_argument("--mode",choices=("fixture","canary","public","old-cached"),required=True);p.add_argument("--source",type=pathlib.Path);p.add_argument("--expected-sha256");p.add_argument("--out",type=pathlib.Path);a=p.parse_args()
 if a.mode=="fixture":return fixture()
 req(a.out is not None and not a.out.exists(),"new explicit output required")
 if a.mode=="old-cached":req(a.source is not None and a.source.is_file() and not a.source.is_symlink(),"exact regular input required");raw=old_cached(a.source.read_bytes(),a.expected_sha256)
 else:raw=target(a.mode)
 with a.out.open("x") as f:f.write(raw)
 a.out.chmod(0o600);print("DE_ONLY_DOT_BRIDGE_RENDERED "+hashlib.sha256(a.out.read_bytes()).hexdigest())
if __name__=="__main__":
 try:main()
 except Exception as e:print("DE_ONLY_DOT_BRIDGE_BLOCKED:"+type(e).__name__,file=sys.stderr);sys.exit(2)

#!/usr/bin/env python3
"""Read one protected literal prefix from pinned source stream. Render only
held DE private nginx bridge; never print URI, never install or reload."""
import pathlib,sys,re,os,subprocess,json
D=pathlib.Path("/root/planeta-de-bandbook-relay-held-20270101")
def main():
 os.umask(0o077)
 raw=sys.stdin.buffer.read(64);uri=raw.decode("ascii").strip()
 assert len(uri)==18 and uri.startswith("/") and uri.endswith("/") and re.fullmatch(r"/[A-Za-z0-9_./-]{8,300}",uri) and ".." not in uri.split("/")
 assert D.is_dir() and not D.is_symlink() and D.stat().st_uid==0 and not D.stat().st_mode&0o077
 assert not (D/"bridge-final.held.conf").exists()
 conf=f'''map $http_upgrade $bandbook_relay_connection_upgrade {{
    default upgrade;
    '' close;
}}
server {{
    listen 127.0.0.1:18802;
    server_name bandbook.site www.bandbook.site;
    access_log off;
    error_log /dev/null crit;
    if ($host !~ ^(?:www\\.)?bandbook\\.site$) {{ return 421; }}
    location ^~ {uri} {{
        proxy_pass http://127.0.0.1:8084;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $http_x_forwarded_for;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $bandbook_relay_connection_upgrade;
        proxy_buffering off;
        proxy_read_timeout 90s;
        proxy_send_timeout 90s;
        access_log off;
    }}
    location / {{ return 404; }}
}}
'''
 p=D/"bridge-final.held.conf"
 with p.open("x") as f:f.write(conf)
 t=D/"bridge-syntax.held.conf"
 try:
  with t.open("x") as f:f.write("pid "+str(D/"syntax.pid")+";\nerror_log /dev/null crit;\nevents { worker_connections 16; }\nhttp {\ninclude "+str(p)+";\n}\n")
  subprocess.run(["nginx","-t","-c",str(t)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=10)
 finally:t.unlink(missing_ok=True)
 print(json.dumps({"held_bridge_syntax_pass":True,"bind":"127.0.0.1:18802","existing_target":"127.0.0.1:8084","exact_literal_prefix":True,"opaque_uri_printed":False,"activation":False}),flush=True)
if __name__=="__main__":
 try:main()
 except Exception as e:raise SystemExit("HELD_BRIDGE_RENDER_BLOCKED:"+type(e).__name__)

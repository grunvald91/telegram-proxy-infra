#!/usr/bin/env python3
"""Render independently reviewed replacement ingress; no install/start.
Canary mode is restricted to exact independent runner IPv4 and short lease.
Production mode additionally requires all independent service proof digests.
"""
import base64,hashlib,ipaddress,json,re,subprocess,tempfile,time
from pathlib import Path
from clean_stage import validate_target
from enrollment_stage import validate_trust
from fi_public_enrollment_stage import protected_read
from fi_dns_signed_grants import utc_seconds
from replacement_dns_catalog import shared,routes
FIELDS={"schemaVersion","nodeId","endpointHost","publicIpv4","mode","runnerIpv4","issuedAt","expiresAt","nodePublicSha256","controllerPublicSha256","dnsReleaseSha256","xrayReleaseSha256","telemtReleaseSha256","catalogSha256","websocketCertificateSha256","externalProofs","subscriberPublicationAllowed","signature"}
SHA=re.compile(r"[a-f0-9]{64}\Z")
PROOFS={"dns","sni","telemt","websocket","reality","awg"}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def compact(x):return json.dumps(x,separators=(",",":"),ensure_ascii=True).encode("ascii")
def sha(x):return hashlib.sha256(x).hexdigest()
def public_ip(ip):
    a=ipaddress.IPv4Address(ip);require(str(a)==ip and a.is_global,"Reviewed public IPv4 required");return a
def message(r):
    require(type(r) is dict and set(r)==FIELDS and type(r["schemaVersion"]) is int and r["schemaVersion"]==1 and
      isinstance(r["nodeId"],str) and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",r["nodeId"]) and r["endpointHost"]==r["nodeId"]+".mnebyvpn.site" and r["mode"] in ("canary","production"),"Invalid ingress release")
    public_ip(r["publicIpv4"]);start=utc_seconds(r["issuedAt"]);end=utc_seconds(r["expiresAt"])
    hashes=[r[k] for k in ("nodePublicSha256","controllerPublicSha256","dnsReleaseSha256","xrayReleaseSha256","telemtReleaseSha256","catalogSha256","websocketCertificateSha256")]
    require(all(isinstance(h,str) and SHA.fullmatch(h) for h in hashes) and hashes[0]!=hashes[1] and type(r["externalProofs"]) is dict,"Missing ingress release pins")
    if r["mode"]=="canary":
        public_ip(r["runnerIpv4"]);require(r["runnerIpv4"]!=r["publicIpv4"] and 0<end-start<=600 and r["externalProofs"]=={} and r["subscriberPublicationAllowed"] is False,"Unsafe public canary")
    else:
        require(r["runnerIpv4"] is None and 0<end-start<=7*86400 and set(r["externalProofs"])==PROOFS and
          all(isinstance(h,str) and SHA.fullmatch(h) for h in r["externalProofs"].values()) and r["subscriberPublicationAllowed"] is True,"Public release requires all independent proofs")
    return compact(["MNEBYVPN_REPLACEMENT_PUBLIC_INGRESS_V1",1,r["nodeId"],r["endpointHost"],r["publicIpv4"],r["mode"],r["runnerIpv4"],r["issuedAt"],r["expiresAt"],*hashes,
       [[k,r["externalProofs"][k]] for k in sorted(r["externalProofs"])],r["subscriberPublicationAllowed"]])
def verify_release(target,trust,r,controller,expected,now,*,runner=subprocess.run):
    validate_target(target);validate_trust(target,trust);body=message(r)
    require(r["nodeId"]==target["node_id"] and r["publicIpv4"]==target["ssh_ipv4"] and r["nodePublicSha256"]==trust["node_public_sha256"] and r["controllerPublicSha256"]==trust["controller_public_sha256"] and
       sha(body)==expected and utc_seconds(r["issuedAt"])-15<=now<utc_seconds(r["expiresAt"]),"Ingress release expired or differs from review")
    raw=protected_read(controller,100);require(len(raw)==44 and raw.startswith(bytes.fromhex("302a300506032b6570032100")) and sha(raw)==trust["controller_public_sha256"],"Wrong ingress signer")
    sig=r["signature"];require(isinstance(sig,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",sig),"Missing ingress signature")
    b=base64.urlsafe_b64decode(sig+"==");require(len(b)==64 and base64.urlsafe_b64encode(b).decode().rstrip("=")==sig,"Noncanonical signature")
    with tempfile.TemporaryDirectory(prefix="replacement-ingress-proof-") as folder:
        p=Path(folder);(p/"msg").write_bytes(body);(p/"sig").write_bytes(b);(p/"pub.der").write_bytes(raw)
        runner(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-inkey",str(p/"pub.der"),"-keyform","DER","-rawin","-in",str(p/"msg"),"-sigfile",str(p/"sig")],check=True,capture_output=True,timeout=5)
    return r
def render(target,r,catalog):
    validate_target(target);message(r);require(r["nodeId"]==target["node_id"] and r["publicIpv4"]==target["ssh_ipv4"],"Ingress target mismatch")
    shared.validate_catalog(catalog);require(sha(shared.canonical_json(catalog))==r["catalogSha256"],"Ingress catalog drift")
    node=target["node_id"];ip=target["ssh_ipv4"];host=target["stage_hostname"]
    state="/var/lib/mnebyvpn-nodekit/"+node+"/public-ingress"
    frontdir="/run/mneby-replacement-front-"+node
    acl="" if r["mode"]=="production" else f"    allow {r['runnerIpv4']};\n    deny all;\n"
    streams=[]
    for port,upstream in ((853,18854),(2053,2054),(9446,9447)):
        streams.append(f"  server {{\n    listen {ip}:{port};\n"+acl+f"    proxy_pass 127.0.0.1:{upstream};\n    proxy_connect_timeout 5s;\n    proxy_timeout 10m;\n  }}")
    front=f"""load_module /usr/lib/nginx/modules/ngx_stream_module.so;
user www-data;
worker_processes 1;
error_log stderr crit;
pid {frontdir}/nginx.pid;
events {{ worker_connections 512; }}
stream {{
  access_log off;
{chr(10).join(streams)}
}}
http {{
  access_log off;
  client_body_temp_path {frontdir}/body;
  proxy_temp_path {frontdir}/proxy;
  fastcgi_temp_path {frontdir}/fastcgi;
  uwsgi_temp_path {frontdir}/uwsgi;
  scgi_temp_path {frontdir}/scgi;
  server {{
    listen {ip}:8443 ssl;
    server_name {host};
    ssl_certificate {state}/tls/fullchain.pem;
    ssl_certificate_key {state}/tls/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
{acl}    if ($host != {host}) {{ return 404; }}
    location = /mnebyvpn-vpn/ws {{
      proxy_pass http://127.0.0.1:18946;
      proxy_http_version 1.1;
      proxy_set_header Host {host};
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_buffering off;
      proxy_read_timeout 10m;
    }}
    location / {{ return 404; }}
  }}
}}
"""
    sni=routes.render_nginx(catalog)
    require(sni.count("listen 127.0.0.1:14443;")==1 and sni.count("$fi_upstream")==2,"Private SNI renderer changed")
    sni=sni.replace("/run/mnebyvpn-fi-route-canary.pid","/run/mneby-replacement-sni-"+node+"/nginx.pid").replace("$fi_upstream","$replacement_upstream").replace("listen 127.0.0.1:14443;",f"listen {ip}:443;\n"+acl.rstrip()).replace("stream {","stream {\n  access_log off;\n  limit_conn_zone $binary_remote_addr zone=replacement_sni_limit:1m;").replace("ssl_preread on;","ssl_preread on;\n    limit_conn replacement_sni_limit 12;")
    require("0.0.0.0" not in front+sni and "default \"\";" in sni and "proxy_pass $replacement_upstream" in sni,"Ingress bind or allowlist drift")
    return {"front.conf":front.encode("ascii"),"sni.conf":sni.encode("ascii")}
# SNI worker is separate from localhost-only front and denied local/metadata
# networks at systemd cgroup boundary. Public ingress is not released unless
# live enforcement is independently checked; these are inactive templates.
def unit_sources(target,r):
    validate_target(target);message(r);node=target["node_id"]
    state="/var/lib/mnebyvpn-nodekit/"+node+"/public-ingress"
    public_dir="/opt/mnebyvpn-nodekit/replacement-ingress/"+node
    prefix="mneby-replacement-ingress-"+node
    sni_user="mneby-sni-"+sha(node.encode("ascii"))[:12]
    pre=f"/usr/bin/python3 {public_dir}/recovery/adminvps/replacement_public_ingress_check.py --node-id {node}"
    common=f"""Environment=PYTHONPATH={public_dir}/nodekit:{public_dir}/recovery/adminvps
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077
Restart=no
"""
    lifetime="RuntimeMaxSec=600\n" if r["mode"]=="canary" else "RuntimeMaxSec=604800\n"
    return {
     prefix+"-watch.service":f"""[Unit]
Description=Replacement signed ingress expiry watchdog {node}
[Service]
Type=simple
{common}{lifetime}ExecStart={pre} --watch
""",
     prefix+"-front.service":f"""[Unit]
Description=Reviewed replacement fixed ingress {node}
Requires={prefix}-watch.service
BindsTo={prefix}-watch.service
After={prefix}-watch.service
[Service]
Type=simple
RuntimeDirectory=mneby-replacement-front-{node}
{common}{lifetime}CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_CHOWN
ExecStartPre={pre}
ExecStartPre=/usr/sbin/nginx -t -c {state}/front.conf
ExecStart=/usr/sbin/nginx -g "daemon off;" -c {state}/front.conf
""",
     prefix+"-sni.service":f"""[Unit]
Description=Reviewed replacement domain-limited SNI ingress {node}
Requires={prefix}-watch.service
BindsTo={prefix}-watch.service
After={prefix}-watch.service
[Service]
Type=simple
User={sni_user}
RuntimeDirectory=mneby-replacement-sni-{node}
{common}{lifetime}CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
IPAddressDeny=0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4 ::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8
IPAccounting=true
ExecStartPre=+{pre}
ExecStartPre=/usr/sbin/nginx -t -c {public_dir}/sni.conf
ExecStart=/usr/sbin/nginx -g "daemon off;" -c {public_dir}/sni.conf
"""
    }

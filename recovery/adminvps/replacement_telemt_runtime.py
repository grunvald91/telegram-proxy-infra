#!/usr/bin/env python3
"""Persistent private Telemt candidate: reviewed release and no public bind.
The install plan never starts the service or publishes customers.
"""
import base64,hashlib,json,os,re,subprocess,tempfile,tomllib
from pathlib import Path
from clean_stage import validate_target,no_duplicates
from enrollment_stage import validate_trust
from fi_public_enrollment_stage import protected_read
from replacement_telemt_api_smoke import api_config
from replacement_telemt_smoke import require

FIELDS={"schemaVersion","nodeId","stageHostname","tlsDomain","controllerPublicSha256","transportSha256","reviewRevision","privateOnly","publicActivation","signature"}
def compact(data):return json.dumps(data,separators=(",",":"),ensure_ascii=True).encode("ascii")
def release_message(r):
    require(type(r) is dict and set(r)==FIELDS and type(r["schemaVersion"]) is int and r["schemaVersion"]==1 and
        isinstance(r["nodeId"],str) and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",r["nodeId"]) and r["stageHostname"]==r["nodeId"]+".mnebyvpn.site" and
        r["privateOnly"] is True and r["publicActivation"] is False and type(r["reviewRevision"]) is int and 1<=r["reviewRevision"]<=1000000000 and
        all(isinstance(r[k],str) and re.fullmatch(r"[a-f0-9]{64}",r[k]) for k in ("controllerPublicSha256","transportSha256")),"Invalid private Telemt release")
    domain=r["tlsDomain"]
    require(isinstance(domain,str) and 3<=len(domain)<=253 and "." in domain and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in domain.split(".")),"Invalid FakeTLS domain")
    return compact(["MNEBYVPN_REPLACEMENT_TELEMT_PRIVATE_V1",1,r["nodeId"],r["stageHostname"],domain,r["controllerPublicSha256"],r["transportSha256"],r["reviewRevision"],True,False])

def transport_digest(target,descriptor):
    validate_target(target)
    require(type(descriptor) is dict and set(descriptor)=={"nodeId","nodeHostKeySha256","socketPath"} and descriptor["nodeId"]==target["node_id"] and
        descriptor["socketPath"]=="/run/mneby-replacement-telemt/"+target["node_id"]+".sock","Wrong private Telemt transport target")
    fp=base64.b64decode(target["host_key_fingerprint"].split(":")[1]+"=").hex()
    require(descriptor["nodeHostKeySha256"]==fp,"Private Telemt tunnel host-key pin differs from target")
    return hashlib.sha256(compact(["MNEBYVPN_REPLACEMENT_TELEMT_TRANSPORT_V1",1,descriptor["nodeId"],fp,descriptor["socketPath"]])).hexdigest()

def verify_release(target,trust,r,descriptor,controller,expected,*,runner=subprocess.run):
    validate_trust(target,trust)
    message=release_message(r)
    require(hashlib.sha256(message).hexdigest()==expected and r["nodeId"]==target["node_id"] and
        r["controllerPublicSha256"]==trust["controller_public_sha256"] and r["transportSha256"]==transport_digest(target,descriptor),"Private Telemt release mismatch")
    raw=protected_read(controller,100)
    require(len(raw)==44 and raw.startswith(bytes.fromhex("302a300506032b6570032100")) and hashlib.sha256(raw).hexdigest()==trust["controller_public_sha256"],"Untrusted controller signer")
    sig=r["signature"]
    require(isinstance(sig,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",sig),"Missing Telemt signature")
    signature=base64.urlsafe_b64decode(sig+"==")
    require(len(signature)==64 and base64.urlsafe_b64encode(signature).decode().rstrip("=")==sig,"Noncanonical Telemt signature")
    with tempfile.TemporaryDirectory(prefix="replacement-telemt-release-") as folder:
        p=Path(folder);(p/"msg").write_bytes(message);(p/"sig").write_bytes(signature);(p/"pub.der").write_bytes(raw)
        runner(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-inkey",str(p/"pub.der"),"-keyform","DER","-rawin","-in",str(p/"msg"),"-sigfile",str(p/"sig")],check=True,capture_output=True,timeout=8)
    return r

def seed_config(r,token):
    release_message(r)
    return api_config(r["tlsDomain"],token)

def validate_persistent_config(raw,domain,token):
    require(isinstance(raw,bytes) and 1<=len(raw)<=2_000_000,"Invalid persistent Telemt config size")
    d=tomllib.loads(raw.decode("utf8"))
    require(d["server"]=={"port":9447,"api":{"enabled":True,"listen":"127.0.0.1:9096","whitelist":["127.0.0.1/32"],"auth_header":"Bearer "+token,"read_only":False,"gray_action":"drop"},"listeners":[{"ip":"127.0.0.1"}]} and
        d["general"]["modes"]=={"classic":False,"secure":False,"tls":True} and d["general"]["links"]=={"show":[]} and d["censorship"]["tls_domain"]==domain,"Private Telemt bind/API/mode drift")
    users=d["access"]["users"];enabled=d["access"]["user_enabled"]
    require(type(users) is dict and type(enabled) is dict and 1<=len(users)<=50000 and set(enabled)<=set(users) and
        users.get("smoke_disabled") is not None and enabled.get("smoke_disabled") is False,"Persistent disabled sentinel absent")
    require(all((name=="smoke_disabled" or re.fullmatch(r"dns_[a-f0-9]{24}",name)) and isinstance(secret,str) and re.fullmatch(r"[a-f0-9]{32}",secret) for name,secret in users.items()) and all(type(v) is bool for v in enabled.values()),"Unexpected Telemt identity")
    return d

def unit_source(node):
    require(re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",node),"Invalid node")
    app="/opt/mnebyvpn-nodekit/replacement-telemt/"+node
    state="/var/lib/mnebyvpn-nodekit/"+node+"/telemt-private"
    # Root-only seed/proof copied by explicit protected installer. The service
    # runs DynamicUser and stores the mutable map under its private state dir.
    return f"""[Unit]
Description=Reviewed private Telemt {node}
[Service]
Type=simple
DynamicUser=yes
StateDirectory=mneby-replacement-telemt-{node}
WorkingDirectory=/var/lib/mneby-replacement-telemt-{node}
LoadCredential=seed.toml:{state}/seed.toml
LoadCredential=release.json:{state}/release.json
ExecStartPre=+/usr/bin/python3 {app}/verify.py --node-id {node}
ExecStart=/usr/bin/python3 {app}/run.py {app}/telemt
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
MemoryMax=256M
TasksMax=128
UMask=0077
StandardOutput=null
StandardError=null
Restart=no
"""

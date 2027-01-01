#!/usr/bin/env python3
"""Signed replacement Xray membership and strictly private WS/REALITY config.
No live host access, no old UUID reconstruction, no subscriber publication.
"""
import base64,copy,datetime as dt,hashlib,json,os,re,subprocess,tempfile,uuid
from pathlib import Path
from clean_stage import validate_target,no_duplicates
from enrollment_stage import validate_trust
from fi_public_enrollment_stage import protected_read
from fi_dns_signed_grants import utc_seconds
from vpn_stage import derive_reality_public
SHA=re.compile(r"[a-f0-9]{64}\Z")
FIELDS={"schemaVersion","nodeId","countryCode","privateReleaseSha256","revision","issuedAt","validUntil","grants","signature"}
RELEASE_FIELDS={"schemaVersion","nodeId","countryCode","stageHostname","nodePublicSha256","controllerPublicSha256","materialSha256","reviewRevision","privateOnly","publicActivation","signature"}
MAX=700000
WS_PORT=18946
REALITY_PORT=2054
WS_PATH="/mnebyvpn-vpn/ws"
def require(ok,reason):
    if not ok:raise ValueError(reason)
def compact(x):return json.dumps(x,separators=(",",":"),ensure_ascii=True).encode("ascii")
def digest(x):return hashlib.sha256(x).hexdigest()
def release_message(r):
    require(type(r) is dict and set(r)==RELEASE_FIELDS and type(r["schemaVersion"]) is int and r["schemaVersion"]==1 and
        isinstance(r["nodeId"],str) and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",r["nodeId"]) and r["countryCode"]==r["nodeId"].split("-")[1].upper() and
        r["stageHostname"]==r["nodeId"]+".mnebyvpn.site" and type(r["reviewRevision"]) is int and 1<=r["reviewRevision"]<=1000000000 and
        r["privateOnly"] is True and r["publicActivation"] is False and all(isinstance(r[k],str) and SHA.fullmatch(r[k]) for k in ("nodePublicSha256","controllerPublicSha256","materialSha256")),"Invalid Xray private release")
    return compact(["MNEBYVPN_REPLACEMENT_XRAY_PRIVATE_V1",1,r["nodeId"],r["countryCode"],r["stageHostname"],r["nodePublicSha256"],r["controllerPublicSha256"],r["materialSha256"],r["reviewRevision"],True,False])
def verify_signature(raw,message,sig,*,runner=subprocess.run):
    require(len(raw)==44 and raw.startswith(bytes.fromhex("302a300506032b6570032100")),"Invalid controller SPKI")
    require(isinstance(sig,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",sig),"Invalid signature")
    signature=base64.urlsafe_b64decode(sig+"==")
    require(len(signature)==64 and base64.urlsafe_b64encode(signature).decode().rstrip("=")==sig,"Noncanonical signature")
    with tempfile.TemporaryDirectory(prefix="replacement-xray-signature-") as folder:
        p=Path(folder);(p/"msg").write_bytes(message);(p/"sig").write_bytes(signature);(p/"pub.der").write_bytes(raw)
        runner(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-inkey",str(p/"pub.der"),"-keyform","DER","-rawin","-in",str(p/"msg"),"-sigfile",str(p/"sig")],check=True,capture_output=True,timeout=5)
def verify_release(target,trust,r,controller,expected,material,*,runner=subprocess.run):
    validate_target(target);validate_trust(target,trust);message=release_message(r)
    require(r["nodeId"]==target["node_id"] and r["nodePublicSha256"]==trust["node_public_sha256"] and r["controllerPublicSha256"]==trust["controller_public_sha256"] and r["materialSha256"]==material and digest(message)==expected,"Xray private release differs from review")
    pub=protected_read(controller,100)
    require(digest(pub)==trust["controller_public_sha256"],"Untrusted controller")
    verify_signature(pub,message,r["signature"],runner=runner)
    return r
def snapshot_message(s):
    return compact(["MNEBYVPN_REPLACEMENT_XRAY_SNAPSHOT_V1",1,s["nodeId"],s["countryCode"],s["privateReleaseSha256"],s["revision"],s["issuedAt"],s["validUntil"],
        [[g["entitlementId"],g["billingRevision"],g["credential"],g["expiresAt"]] for g in s["grants"]]])
def uuid_ok(v,version=None):
    try:return isinstance(v,str) and str(uuid.UUID(v))==v and (version is None or uuid.UUID(v).version==version)
    except (ValueError,TypeError):return False
def verified_snapshot(target,trust,release,controller,raw,now,*,runner=subprocess.run):
    validate_target(target);validate_trust(target,trust)
    require(isinstance(raw,bytes) and 1<=len(raw)<=MAX,"Snapshot size")
    s=json.loads(raw,object_pairs_hook=no_duplicates)
    require(type(s) is dict and set(s)==FIELDS and type(s["schemaVersion"]) is int and s["schemaVersion"]==1 and s["nodeId"]==target["node_id"] and
        s["countryCode"]==target["country"].upper() and s["privateReleaseSha256"]==release and type(s["revision"]) is int and 1<=s["revision"]<=1000000000,"Snapshot identity mismatch")
    start=utc_seconds(s["issuedAt"]);end=utc_seconds(s["validUntil"])
    require(start-15<=now<end and 0<end-start<=120 and type(s["grants"]) is list and len(s["grants"])<=2048,"Expired or future snapshot")
    ids=set();credentials=set();last=""
    for g in s["grants"]:
        require(type(g) is dict and set(g)=={"entitlementId","billingRevision","credential","expiresAt"} and uuid_ok(g["entitlementId"]) and uuid_ok(g["credential"],4) and
            g["entitlementId"]>last and g["entitlementId"] not in ids and g["credential"] not in credentials and type(g["billingRevision"]) is int and 1<=g["billingRevision"]<=1000000000 and
            start<utc_seconds(g["expiresAt"])<=start+100*86400+1,"Invalid Xray grant")
        last=g["entitlementId"];ids.add(last);credentials.add(g["credential"])
    pub=protected_read(controller,100);require(digest(pub)==trust["controller_public_sha256"],"Wrong controller signing key")
    verify_signature(pub,snapshot_message(s),s["signature"],runner=runner)
    return s
def material_digest(target,manifest,template_raw):
    validate_target(target)
    require(type(manifest) is dict and manifest.get("node_id")==target["node_id"] and manifest.get("advertise_host")==target["stage_hostname"] and manifest.get("state")=="staged" and
         manifest.get("vpn_users_enabled") is False and manifest.get("activation_enabled") is False and manifest.get("controller_enrolled") is False and manifest.get("independent_e2e_verified") is False and
         manifest.get("vpn_port")==2053 and manifest.get("reality_sni")=="www.cloudflare.com" and
         isinstance(manifest.get("xray_sha256"),str) and SHA.fullmatch(manifest["xray_sha256"]) and isinstance(manifest.get("reality_public_key"),str) and re.fullmatch(r"[A-Za-z0-9_-]{43}",manifest["reality_public_key"]) and
         isinstance(manifest.get("reality_short_id"),str) and re.fullmatch(r"[a-f0-9]{16}",manifest["reality_short_id"]),"Invalid staged Xray material")
    return digest(compact(["MNEBYVPN_REPLACEMENT_XRAY_MATERIAL_V1",1,target["node_id"],target["stage_hostname"],manifest["xray_sha256"],manifest["reality_public_key"],manifest["reality_short_id"],digest(template_raw),WS_PORT,REALITY_PORT,WS_PATH]))
def config(target,manifest,template_raw,snapshot,now,*,derive=derive_reality_public):
    material_digest(target,manifest,template_raw)
    t=json.loads(template_raw,object_pairs_hook=no_duplicates)
    require(type(t) is dict and set(t)=={"log","inbounds","outbounds"} and t["log"]=={"loglevel":"warning"} and len(t["inbounds"])==1 and
        t["outbounds"]==[{"tag":"direct","protocol":"freedom"}],"Unexpected staged Xray template")
    reality=t["inbounds"][0];r=reality.get("streamSettings",{}).get("realitySettings",{})
    require(reality.get("tag")=="nodekit-"+target["node_id"]+"-reality" and reality.get("listen")=="0.0.0.0" and reality.get("port")==2053 and reality.get("protocol")=="vless" and reality.get("settings")=={"clients":[],"decryption":"none"} and
        reality["streamSettings"].get("network")=="tcp" and reality["streamSettings"].get("security")=="reality" and set(r)=={"show","target","xver","serverNames","privateKey","shortIds"} and
        r["show"] is False and r["target"]=="www.cloudflare.com:443" and r["xver"]==0 and r["serverNames"]==["www.cloudflare.com"] and r["shortIds"]==[manifest["reality_short_id"]],"Unexpected REALITY template")
    def run(args,*,input):return subprocess.run(args,input=input,capture_output=True,check=True,timeout=8)
    require(derive(r["privateKey"],Path("/usr/bin/openssl"),run)==manifest["reality_public_key"],"Invalid staged REALITY keypair")
    require(now<utc_seconds(snapshot["validUntil"]),"Expired Xray membership")
    clients=[{"id":g["credential"],"level":0} for g in snapshot["grants"] if utc_seconds(g["expiresAt"])>now]
    real=copy.deepcopy(reality);real["listen"]="127.0.0.1";real["port"]=REALITY_PORT;real["settings"]["clients"]=[c|{"flow":"xtls-rprx-vision"} for c in clients]
    ws={"tag":"replacement-"+target["node_id"]+"-ws","listen":"127.0.0.1","port":WS_PORT,"protocol":"vless","settings":{"clients":clients,"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":WS_PATH}}}
    return {"log":{"loglevel":"none"},"inbounds":[ws,real],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"deny-local","protocol":"blackhole"}],
        "routing":{"domainStrategy":"IPOnDemand","rules":[{"type":"field","ip":["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.168.0.0/16","224.0.0.0/4","240.0.0.0/4","::/128","::1/128","fc00::/7","fe80::/10","ff00::/8"],"outboundTag":"deny-local"}]}}
def atomic_json(path,value):
    fd,temp=tempfile.mkstemp(prefix=".replacement-xray-",dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as f:f.write(compact(value)+b"\n");f.flush();os.fsync(f.fileno())
        os.replace(temp,path)
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:Path(temp).unlink(missing_ok=True)
def observe(path,s):
    row={"nodeId":s["nodeId"],"releaseSha256":s["privateReleaseSha256"],"revision":s["revision"],"transcriptSha256":digest(snapshot_message(s))}
    if path.exists() or path.is_symlink():
        old=json.loads(protected_read(path,4096),object_pairs_hook=no_duplicates)
        require(type(old) is dict and set(old)==set(row) and old["nodeId"]==row["nodeId"] and old["releaseSha256"]==row["releaseSha256"] and type(old["revision"]) is int and 1<=old["revision"]<=row["revision"] and
            (old["revision"]!=row["revision"] or old["transcriptSha256"]==row["transcriptSha256"]),"Xray snapshot rollback or collision")
        if old==row:return
    atomic_json(path,row)

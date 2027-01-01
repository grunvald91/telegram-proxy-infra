#!/usr/bin/env python3
"""Scoped RU188 final controller capture. Never stops, starts, or changes any service.
Requires independently approved current freeze gate and zero external PG sessions.
Data-only, encrypted MNEBAK, no Flight/BandSync or code."""
import argparse,datetime as dt,hashlib,io,json,os,pathlib,re,stat,subprocess,sys,tarfile,tempfile
from pathlib import Path
import importlib.util
spec=importlib.util.spec_from_file_location('trusted_final_delta',Path(__file__).with_name('final-delta.py'))
old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)

C="mnebyvpn-stage-postgres"
UNITS={"mnebyvpn-awg-delivery.service","mnebyvpn-by-de-dns-meter.service","mnebyvpn-fi-dns-meter.service","mnebyvpn-fi-dns-publisher.service"}
DOCKER={"mnebyvpn-bot-info","mnebyvpn-purchase-notices","mnebyvpn-vpn-worker","mnebyvpn-dns-mtproxy-bonus-worker","mnebyvpn-stage-web","mnebydns-personal-dot","mnebydns-personal-dot-private","mnebydns-personal-dot-private-previous-20261117"}
PRESERVE={"mnebyvpn-fi-awg-ingress.service","mnebyvpn-fi-dns-reverse.service","mnebyvpn-owner-telemt-tunnel.service","mneby-awg-tg-relay.service"}
POLICY="/etc/mnebydns/personal-dot/policy-shared-e0c7e4e3f57f39cf1108a16f0ea333cfc4b165bcf4490263d62e3026712eb970.json"
POLICY_SHA="e0c7e4e3f57f39cf1108a16f0ea333cfc4b165bcf4490263d62e3026712eb970"
LEGACY_POLICY="/etc/mnebydns/personal-dot/policy-derived-from-de89-20261115.json"
LEGACY_SHA="bd32adfe3059f652d5b07ef6787ec257c41a5de0a2fb66ed42a723d0b4a7246a"
DNS_DATA={POLICY,LEGACY_POLICY,"/etc/mnebydns/personal-dot/fullchain.pem","/etc/mnebydns/personal-dot/privkey.pem"}
AWG_DATA={"/root/mnebyvpn-controller/controller-signing-key.pem","/root/mnebyvpn-controller/awg-delivery-ssh","/root/mnebyvpn-controller/awg-delivery-known_hosts","/root/mnebyvpn-controller/fi-known_hosts","/root/mnebyvpn-controller/controller-public.spki","/root/mnebyvpn-controller/fi-node-public.spki"}
AWG_HASHES={"/root/mnebyvpn-controller/controller-signing-key.pem":"811f3e636aae3a87b042615440901c537f38e38704c998f8c74fc8be1493fca2","/root/mnebyvpn-controller/awg-delivery-ssh":"297048417e84605e70d312c85ce816c07d5e22fee321de8008ab2ae638966a07","/root/mnebyvpn-controller/awg-delivery-known_hosts":"bb3bcb3c04c73af8656d04c87e00726d2c61064838d7656369742d5b0cf018f5","/root/mnebyvpn-controller/fi-known_hosts":"bb3bcb3c04c73af8656d04c87e00726d2c61064838d7656369742d5b0cf018f5","/root/mnebyvpn-controller/controller-public.spki":"e4c862bd0171e5be4ae64770a555029e090d3a8fcfa5ef2a82ffb0b798552844","/root/mnebyvpn-controller/fi-node-public.spki":"c3689b687e8888d15e3ece8e45cf7d01672b9dadb77b1963a7871ffd8e967ed9"}
FI_SNAPSHOT="/var/lib/mnebyvpn-fi-dns-controller/snapshot.json"
FILES={
"/opt/mnebyvpn/bot/web.env","/opt/mnebyvpn/bot/worker.env","/opt/mnebyvpn/bot/purchase-notices-cutover.env","/opt/mnebyvpn/bot/provisioner.key",
"/opt/mnebyvpn/public/web.env","/opt/mnebyvpn/public/auth-db.env","/opt/mnebyvpn/public/billing-db.env","/opt/mnebyvpn/public/subscription-db.env","/opt/mnebyvpn/public/prodamus.env","/opt/mnebyvpn/public/yookassa.env",
"/opt/mnebyvpn/staging/postgres.env","/opt/mnebyvpn/staging/web.env","/root/mnebyvpn-controller/config/awg-delivery.env","/root/mnebyvpn-controller/config/fi-dns-meter.env","/root/mnebyvpn-controller/config/fi-dns-publisher.env","/root/mnebyvpn-controller/config/fi-enrollment.env","/etc/mnebyvpn-owner-mtproxy/worker.env"}|DNS_DATA|AWG_DATA|{FI_SNAPSHOT}
DBS=("mnebyvpn_public","mnebyvpn_stage")
def require(ok,msg): old.require(ok,msg)
def sql(db,q):
    return old.call(["/usr/bin/docker","exec",C,"sh","-c",'PGPASSWORD="$POSTGRES_PASSWORD" psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1" -At -c "$2"',"sh",db,q]).strip()
def validate_gate(g,now):
    keys={"schema_version","source","scope","quiesced_at","target_ready","operator_approved","no_dual_writers","de_callback_fenced","stopped_systemd","stopped_docker"}
    require(set(g)==keys and g["schema_version"]==1 and g["source"]=="ru188" and g["scope"]=="mneby-controller-only","wrong gate")
    require(all(g[k] is True for k in ("target_ready","operator_approved","no_dual_writers","de_callback_fenced")),"missing approval")
    require(isinstance(g["stopped_systemd"],list) and len(g["stopped_systemd"])==len(UNITS) and set(g["stopped_systemd"])==UNITS,"wrong systemd set")
    require(isinstance(g["stopped_docker"],list) and len(g["stopped_docker"])==len(DOCKER) and set(g["stopped_docker"])==DOCKER,"wrong container set")
    require(-30 <= (now-old.parse_time(g["quiesced_at"])).total_seconds() <= 900,"stale gate")
def check_gate(path):
    s=path.lstat();require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and s.st_size<16000,"unsafe gate")
    g=json.loads(path.read_text());validate_gate(g,dt.datetime.now(dt.timezone.utc))
    for u in sorted(UNITS):
        require(subprocess.run(["systemctl","is-active",u],capture_output=True,text=True,timeout=10).stdout.strip() in {"inactive","failed"},"source unit active")
    for c in sorted(DOCKER):
        require(old.call(["docker","inspect","--format","{{.State.Running}}",c]).strip()=="false","source container active")
    # DE/web pools, DNS services, other writers must disconnect before dump.
    q="SELECT count(*) FROM pg_stat_activity WHERE datname IN ('mnebyvpn_public','mnebyvpn_stage') AND backend_type='client backend' AND pid<>pg_backend_pid()"
    require(sql("postgres",q)=="0","remaining source DB client sessions; do not capture")
    return g
def safe_file(p):
    p=Path(p);s=p.lstat()
    require(p.is_absolute() and p.resolve()==p and stat.S_ISREG(s.st_mode) and (s.st_uid==0 or (str(p) in DNS_DATA and s.st_uid==1001)) and s.st_size<=1024**2 and not s.st_mode&0o022 and not s.st_mode&0o111,"unsafe exact member")
    require(not p.read_bytes()[:4] in (b"\x7fELF",b"MZ\x90\x00",b"\x00asm") and not p.read_bytes().startswith(b"#!"),"executable rejected")
    return p
def inspect_runtime(work,manifest):
    # Runtime environment data only: never old Cmd/Entrypoint/source.
    records={}
    cert_paths=set()
    for c in sorted(DOCKER|{C}):
        j=json.loads(old.call(["docker","inspect",c]))[0]
        env={}
        for v in j["Config"]["Env"]:
            k,sep,value=v.partition("=")
            require(sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*",k),"invalid env")
            if k in env:require(env[k]==value,"duplicate unequal env")
            env[k]=value
        records[c]=env
        if c.startswith("mnebydns-personal-dot"):
            for k in ("MNEBYDNS_PERSONAL_DOT_ROUTE_POLICY_FILE","MNEBYDNS_PERSONAL_DOT_TLS_CERT_FILE","MNEBYDNS_PERSONAL_DOT_TLS_KEY_FILE"):
                x=env.get(k,"")
                if not x:continue
                prefix="/run/mnebydns-personal/"
                require(x.startswith(prefix) and re.fullmatch(r"[A-Za-z0-9_.-]{1,200}",x[len(prefix):]),"unexpected DNS material path")
                p=Path("/etc/mnebydns/personal-dot")/x[len(prefix):]
                if k.endswith("POLICY_FILE"):
                    expected=LEGACY_POLICY if c.endswith("previous-20261117") else POLICY
                    expected_sha=LEGACY_SHA if expected==LEGACY_POLICY else POLICY_SHA
                    require(str(p)==expected and old.hash_file(p)==expected_sha,"live policy changed: review")
                else:cert_paths.add(str(p))
    p=work/"runtime-env.json";p.write_text(json.dumps(records,sort_keys=True));os.chmod(p,0o600)
    manifest["runtime_env_containers"]=len(records)
    return p,cert_paths
def capture(gate,here):
    os.umask(0o077);require(os.geteuid()==0,"root only");old.target_check("ru188")
    g=check_gate(gate)
    from cryptography.hazmat.primitives import serialization
    from mnebyvpn_seal import public_fp
    public=here/"mnebyvpn-recovery-public.pem"
    require(public_fp(serialization.load_pem_public_key(public.read_bytes()))==old.KEY_FP,"wrong recovery key")
    require(old.hash_file(Path(POLICY))==POLICY_SHA,"policy changed")
    base=Path("/var/backups/mnebyvpn-sealed");base.mkdir(mode=0o700,exist_ok=True)
    s=base.lstat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077,"unsafe output")
    stamp=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output=base/("ru188-mneby-controller-final-"+stamp+".tar.gz.mnebak")
    require(not output.exists(),"refuse overwrite")
    manifest={"format":4,"source":"ru188","scope":"mneby-controller-only; no legacy executable or unrelated apps","created_utc":stamp,"gate":g,"entries":[],"postgresql":[],"policy_sha256":POLICY_SHA}
    q="SELECT 'entitlements',count(*) FROM entitlements UNION ALL SELECT 'links',count(*) FROM vpn_subscription_links UNION ALL SELECT 'ack',count(*) FROM vpn_subscription_links l JOIN entitlements e ON e.id=l.entitlement_id WHERE l.revoked_at IS NULL AND e.expires_at>now() AND EXISTS(SELECT 1 FROM provisioning_state p WHERE p.entitlement_id=e.id AND p.applied_revision=e.revision)"
    manifest["canonical_counts"]=sql("mnebyvpn_stage",q).splitlines()
    require(set(sql("postgres","SELECT datname FROM pg_database WHERE NOT datistemplate").splitlines())==set(DBS)|{"postgres"},"unexpected cluster DB inventory")
    with tempfile.TemporaryDirectory(prefix="mneby-controller-final-",dir="/var/tmp") as tmp:
        work=Path(tmp);runtime,certs=inspect_runtime(work,manifest)
        # Exact known files, missing optional paths tracked, never recurse.
        members=[(runtime,"runtime/container-env.json")]
        manifest["missing_optional"]=[]
        for x in sorted(FILES|certs):
            p=Path(x)
            if not p.exists():
                require(x not in DNS_DATA and x not in AWG_DATA and x!=FI_SNAPSHOT and x not in certs and x!="/opt/mnebyvpn/bot/provisioner.key","required path missing")
                manifest["missing_optional"].append(x);continue
            if x in AWG_HASHES: require(hashlib.sha256(p.read_bytes()).hexdigest()==AWG_HASHES[x] and p.stat().st_mode&0o777==0o600,"AWG/FI authenticated data drift")
            if x==FI_SNAPSHOT:
                snap=json.loads(p.read_bytes());require(p.stat().st_mode&0o777==0o600 and isinstance(snap,dict) and set(snap)=={"countryCode","grants","issuedAt","nodeId","revision","schemaVersion","signature","validUntil"},"invalid historical signed FI snapshot")
            members.append((safe_file(p),"rootfs/"+x.lstrip("/")))
        # Dedicated known key filename candidates: capture only exact regular key suffix
        # under the reviewed controller config root; never old code.
        for p in sorted(Path("/root/mnebyvpn-controller/config").iterdir()):
            if p.suffix in {".key",".pem"} and p.is_file():
                members.append((safe_file(p),"rootfs/"+str(p).lstrip("/")))
        b=["/usr/bin/docker","exec","-i",C]
        glob=work/"globals.sql";old.run_dump(b+["sh","-c",'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dumpall -U "$POSTGRES_USER" --globals-only'],glob)
        members.append((glob,"postgres/globals.sql"))
        for db in DBS:
            d=work/(db+".dump")
            old.run_dump(b+["sh","-c",'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump -Fc -U "$POSTGRES_USER" --dbname="$1"',"sh",db],d)
            with d.open("rb") as f:subprocess.run(b+["pg_restore","-l"],stdin=f,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=120)
            n="postgres/"+db+".dump";members.append((d,n))
            manifest["postgresql"].append({"database":db,"archive":n,"sha256":old.hash_file(d),"structural_check":"pg_restore-list"})
        require(len({n for p,n in members})==len(members),"duplicate member")
        require(sum(p.stat().st_size for p,n in members)<=512*1024**2,"archive too large")
        proc=subprocess.Popen([sys.executable,str(here/"mnebyvpn_seal.py"),"encrypt","--public-key",str(public),"--output",str(output)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=proc.stdin,mode="w|gz",dereference=False) as t:
                for p,n in members:old.archive_one(t,p,n,manifest)
                raw=json.dumps(manifest,sort_keys=True).encode();i=tarfile.TarInfo("MANIFEST.json");i.size=len(raw);i.mode=0o600;t.addfile(i,io.BytesIO(raw))
            proc.stdin.close();require(proc.wait(timeout=300)==0,"encryption failed")
            check_gate(gate)
            require(sql("mnebyvpn_stage",q).splitlines()==manifest["canonical_counts"],"canonical counts changed")
        except BaseException:
            if proc.poll() is None:proc.kill();proc.wait()
            output.unlink(missing_ok=True);raise
    print(json.dumps({"backup_filename":output.name,"ciphertext_sha256":old.hash_file(output),"ciphertext_bytes":output.stat().st_size,"recipient_fingerprint":old.KEY_FP,"postgresql_databases":2,"members":len(manifest["entries"]),"canonical_counts":manifest["canonical_counts"],"policy_sha256":POLICY_SHA,"quiesced_writers_rechecked":True}),flush=True)
def selftest():
    now=dt.datetime.now(dt.timezone.utc)
    g={"schema_version":1,"source":"ru188","scope":"mneby-controller-only","quiesced_at":now.isoformat().replace("+00:00","Z"),"target_ready":True,"operator_approved":True,"no_dual_writers":True,"de_callback_fenced":True,"stopped_systemd":sorted(UNITS),"stopped_docker":sorted(DOCKER)}
    validate_gate(g,now)
    for k,v in (("operator_approved",False),("de_callback_fenced",False),("stopped_systemd",sorted(UNITS)+["flight-bot.service"]),("stopped_docker",[]),("quiesced_at","2020-01-01T00:00:00Z")):
        try:validate_gate(dict(g,**{k:v}),now)
        except RuntimeError:continue
        raise AssertionError("invalid gate accepted")
    assert not any("flight" in p or "bandsong" in p for p in FILES)
    print("MNEBY_SCOPED_GATE_OFFLINE_PASS")
def main():
    p=argparse.ArgumentParser();p.add_argument("--selftest",action="store_true");p.add_argument("--gate",type=Path);a=p.parse_args()
    if a.selftest:selftest();return 0
    require(a.gate is not None,"explicit gate needed");capture(a.gate,Path(__file__).resolve().parent);return 0
if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception:print("MNEBY_SCOPED_CAPTURE_BLOCKED",file=sys.stderr);raise SystemExit(2)

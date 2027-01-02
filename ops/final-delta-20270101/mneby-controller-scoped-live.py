#!/usr/bin/env python3
"""Emergency RU188 scoped LIVE read-only MNEBAK. Not final/restore authority."""
import datetime as dt, hashlib, importlib.util, io, json, os, stat, subprocess, sys, tarfile, tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("trusted_scope",HERE/"mneby-controller-scoped-final.py")
scope=importlib.util.module_from_spec(spec);spec.loader.exec_module(scope)
old=scope.old
from cryptography.hazmat.primitives import serialization
from mnebyvpn_seal import public_fp
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def stable_bytes(path,owners):
    # A stable descriptor snapshot tolerates an atomic publisher file replacement
    # but rejects in-place writes, symlinks and changed file metadata.
    for _ in range(4):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            a=os.fstat(fd)
            require(stat.S_ISREG(a.st_mode) and a.st_uid in owners and a.st_size<=1024**2 and not a.st_mode&0o133,"unsafe source")
            with os.fdopen(os.dup(fd),"rb") as f: data=f.read(1024**2+1)
            b=os.fstat(fd)
            if (a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) and len(data)==a.st_size:
                require(not data.startswith((b"#!",b"\x7fELF",b"MZ\x90\x00",b"\x00asm")),"code rejected")
                return data,a
        finally: os.close(fd)
    raise RuntimeError("unstable file")
def capture():
    os.umask(0o077);require(os.geteuid()==0,"root source only");old.target_check("ru188")
    public=HERE/"mnebyvpn-recovery-public.pem"
    require(public_fp(serialization.load_pem_public_key(public.read_bytes()))==old.KEY_FP,"wrong owner key")
    require(old.hash_file(Path(scope.POLICY))==scope.POLICY_SHA,"DNS policy drift")
    base=Path("/var/backups/mnebyvpn-sealed")
    base.mkdir(mode=0o700,exist_ok=True)
    b=base.lstat();require(stat.S_ISDIR(b.st_mode) and b.st_uid==0 and not b.st_mode&0o077,"unsafe output")
    stamp=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output=base/("ru188-mneby-controller-live-"+stamp+".tar.gz.mnebak")
    require(not output.exists(),"refuse overwrite")
    manifest={"format":5,"source":"ru188","scope":"mneby-controller-only; LIVE emergency read-only data recovery snapshot","created_utc":stamp,"final_consistent":False,"cutover_allowed":False,"cross_database_consistency":False,"entries":[],"postgresql":[],"missing_optional":[],"policy_sha256":scope.POLICY_SHA,"source_writers_not_frozen":True}
    print("LIVE_CAPTURE_IDENTITY_OWNER_KEY_PASS",flush=True)
    require(set(scope.sql("postgres","SELECT datname FROM pg_database WHERE NOT datistemplate").splitlines())==set(scope.DBS)|{"postgres"},"unexpected cluster inventory")
    with tempfile.TemporaryDirectory(prefix="mneby-controller-live-",dir="/var/tmp") as tmp:
        work=Path(tmp)
        runtime,certs=scope.inspect_runtime(work,manifest)
        members=[(runtime,"runtime/container-env.json",None)]
        paths=set(scope.FILES)|certs
        for p in sorted(Path("/root/mnebyvpn-controller/config").iterdir()):
            if p.suffix in {".key",".pem"} and p.is_file(): paths.add(str(p))
        for n,x in enumerate(sorted(paths)):
            p=Path(x)
            if not p.exists():
                require(x not in scope.DNS_DATA and x not in scope.AWG_DATA and x!=scope.FI_SNAPSHOT and x not in certs and x!="/opt/mnebyvpn/bot/provisioner.key","mandatory config missing")
                manifest["missing_optional"].append(x);continue
            require(p.is_absolute() and p.resolve()==p,"indirect path")
            data,meta=stable_bytes(p,{0,1001} if x in scope.DNS_DATA else {0})
            if x in scope.AWG_HASHES:
                require(hashlib.sha256(data).hexdigest()==scope.AWG_HASHES[x] and stat.S_IMODE(meta.st_mode)==0o600,"protected AWG data drift")
            if x==scope.FI_SNAPSHOT:
                snap=json.loads(data)
                require(stat.S_IMODE(meta.st_mode)==0o600 and isinstance(snap,dict) and set(snap)=={"countryCode","grants","issuedAt","nodeId","revision","schemaVersion","signature","validUntil"},"invalid historical FI snapshot")
            out=work/("member-"+str(n));out.write_bytes(data)
            members.append((out,"rootfs/"+x.lstrip("/"),meta))
        print("LIVE_CAPTURE_EXACT_CONFIG_STAGED",flush=True)
        dbexec=["/usr/bin/docker","exec","-i",scope.C]
        glob=work/"globals.sql"
        old.run_dump(dbexec+["sh","-c",'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dumpall -U "$POSTGRES_USER" --globals-only'],glob)
        members.append((glob,"postgres/globals.sql",None))
        for db in scope.DBS:
            d=work/(db+".dump")
            old.run_dump(dbexec+["sh","-c",'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump -Fc -U "$POSTGRES_USER" --dbname="$1"',"sh",db],d)
            with d.open("rb") as f:subprocess.run(dbexec+["pg_restore","-l"],stdin=f,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=120)
            require(d.open("rb").read(5)==b"PGDMP","invalid PG dump")
            name="postgres/"+db+".dump";members.append((d,name,None))
            manifest["postgresql"].append({"database":db,"archive":name,"sha256":old.hash_file(d),"structural_check":"pg_restore-list"})
            print("LIVE_CAPTURE_DB_VALIDATED",db,flush=True)
        require(len({n for p,n,m in members})==len(members) and len(members)<=80 and sum(p.stat().st_size for p,n,m in members)<=512*1024**2,"archive bounds")
        proc=subprocess.Popen([sys.executable,str(HERE/"mnebyvpn_seal.py"),"encrypt","--public-key",str(public),"--output",str(output)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=proc.stdin,mode="w|gz",dereference=False) as t:
                for p,n,m in members:
                    info=t.gettarinfo(str(p),arcname=n)
                    require(info.isreg(),"regular only")
                    if m is not None: info.uid=m.st_uid;info.gid=m.st_gid;info.mode=stat.S_IMODE(m.st_mode)
                    with p.open("rb") as f:t.addfile(info,f)
                    manifest["entries"].append({"name":n,"size":info.size,"sha256":old.hash_file(p)})
                raw=json.dumps(manifest,sort_keys=True).encode();i=tarfile.TarInfo("MANIFEST.json");i.size=len(raw);i.mode=0o600;t.addfile(i,io.BytesIO(raw))
            proc.stdin.close();require(proc.wait(timeout=300)==0,"encryption failed")
        except BaseException:
            if proc.poll() is None:proc.kill();proc.wait()
            output.unlink(missing_ok=True);raise
    print(json.dumps({"backup_filename":output.name,"ciphertext_sha256":old.hash_file(output),"ciphertext_bytes":output.stat().st_size,"recipient_fingerprint":old.KEY_FP,"postgresql_databases":2,"members":len(manifest["entries"]),"missing_optional_count":len(manifest["missing_optional"]),"final_consistent":False,"cutover_allowed":False}),flush=True)
def selftest():
    assert "fi" in scope.FI_SNAPSHOT and len(scope.DBS)==2 and len(scope.AWG_HASHES)==6
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/"data";p.write_bytes(b"snapshot");p.chmod(0o600)
        assert stable_bytes(p,{os.getuid()})[0]==b"snapshot"
        for data in (b"#!/bin/bash\n",b"\x7fELF"):
            p.write_bytes(data)
            try:stable_bytes(p,{os.getuid()})
            except RuntimeError:continue
            raise AssertionError("executable accepted")
        p.unlink();p.symlink_to("/etc/passwd")
        try:stable_bytes(p,{os.getuid()})
        except OSError:pass
        else:raise AssertionError("symlink accepted")
    print("LIVE_CAPTURE_FIXTURE_PASS")
if __name__=="__main__":
    try:
        if sys.argv[1:]==["--selftest"]:selftest()
        elif sys.argv[1:]==[]:capture()
        else:raise RuntimeError("invalid arguments")
    except Exception:
        print("MNEBY_CONTROLLER_LIVE_CAPTURE_BLOCKED",file=sys.stderr)
        raise SystemExit(2)

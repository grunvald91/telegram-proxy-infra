#!/usr/bin/env python3
"""Independent RU188 Flight and BandSongBook final data-only capture.
No MNEBY, VPN, relay, DNS, other DB, or old application code scope.
Production CLI requires a fresh explicit authorization marker and exact gate.
"""
import argparse, contextlib, datetime as dt, hashlib, io, json, os, re, sqlite3, stat, subprocess, sys, tarfile, tempfile
from pathlib import Path

SOURCE="ru188-flight-bandsync"
HOST="188.120.254.223"
KEY_FP="474f0a9f39ac67c3a51492ea715d0e25e86651260c5c75526d05e270646ae451"
UNITS=("flight-bot.service","flight-passenger-web.service","bandsongbook-sync.service")
CUTOFF="2027-01-01T14:54:08Z"
MAX_HASH=4*1024**3
MAX_DELTA=768*1024**2
MAX_DB=512*1024**2
MAX_FILES=10000
CHANNEL_STATE="opt/flight_bot/private_cache/channel_publication.json"
EXACT={
"opt/flight_bot/.env":"legacy-config",
"etc/flight-bot/airlabs.env":"legacy-config",
"etc/flight-bot-profile.key":"legacy-config",
"opt/flight_bot/private_cache/discovery.sqlite3":"legacy-state",
CHANNEL_STATE:"legacy-state",
"opt/bandsongbook-sync/.env":"legacy-config",
"opt/bandsongbook-sync/sync.db":"legacy-state"}
CODE_EXT={".sh",".bash",".zsh",".py",".pyc",".js",".mjs",".cjs",".ts",".tsx",".jsx",".php",".rb",".pl",".go",".rs",".c",".h",".cpp",".java",".class",".jar",".dll",".so",".dylib",".exe",".msi",".bat",".cmd",".ps1",".wasm"}
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def now():return dt.datetime.now(dt.timezone.utc)
def parse_time(v):
    require(isinstance(v,str) and v.endswith("Z"),"UTC time required")
    return dt.datetime.fromisoformat(v.replace("Z","+00:00"))
def authorize(marker,clock=None):
    expect={"schema_version","source","confirmation","requested_utc","target_ready","operator_approved","no_dual_writers"}
    require(set(marker)==expect and type(marker["schema_version"]) is int and marker["schema_version"]==1 and marker["source"]==SOURCE and marker["confirmation"]=="FREEZE_RU188_FLIGHT_BANDSYNC_ONLY" and all(marker[x] is True for x in ("target_ready","operator_approved","no_dual_writers")),"invalid scoped authorization")
    age=((clock or now())-parse_time(marker["requested_utc"])).total_seconds()
    require(-30<=age<=900,"stale authorization")
def safe_rel(name):
    require(isinstance(name,str) and 1<=len(name)<=300 and re.fullmatch(r"[A-Za-z0-9_./-]+",name) and not name.startswith("/") and all(x not in {"",".",".."} for x in name.split("/")),"unsafe file reference")
    return Path(name)
def file_at(root,rel):
    p=root/safe_rel(rel)
    require(p.resolve(strict=True)==p and not p.is_symlink() and stat.S_ISREG(p.lstat().st_mode),"unsafe source regular file")
    return p
def hash_file(p):
    h=hashlib.sha256()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno());require(stat.S_ISREG(a.st_mode),"nonregular source")
        for part in iter(lambda:f.read(1024*1024),b""):h.update(part)
        b=os.fstat(f.fileno())
    require((a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_ino,b.st_size,b.st_mtime_ns),"file changed during hash")
    return h.hexdigest()
def snapshot(p,out):
    require(p.is_file() and not p.is_symlink(),"missing SQLite")
    with contextlib.closing(sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=30)) as src,contextlib.closing(sqlite3.connect(out)) as db:
        src.backup(db)
        require(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)],"SQLite integrity")
    return out
def descriptor(root,rel,kind,selected=True,sqlite=False,baseline="1970-01-01T00:00:00Z"):
    p=file_at(root,rel);a=p.stat();h=hash_file(p);b=p.stat()
    require((a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_ino,b.st_size,b.st_mtime_ns),"source changed")
    return {"name":"rootfs/"+rel,"size":a.st_size,"sha256":h,"mtime_ns":a.st_mtime_ns,"kind":kind,"baseline":baseline,"selected":selected,"sqlite":sqlite}
def validate_channel_state(root):
    """Keep binding IDs plus dedupe dates; never log values or copy unrelated cache."""
    p=file_at(root,CHANNEL_STATE)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and 2<=before.st_size<=32768,"invalid channel state file")
        raw=f.read(32769);after=os.fstat(f.fileno())
        require(len(raw)==before.st_size and (before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns),"channel state changed")
    try:
        payload=json.loads(raw)
        require(isinstance(payload,dict) and set(payload)=={"channels"} and isinstance(payload["channels"],dict) and set(payload["channels"])=={"moscow","sochi"},"invalid flight channel state")
        allowed={"chat_id","title","username","last_published_date","last_attempt_date","last_attempt_status","last_attempt_at","last_failure_alert_date"}
        ids=[]
        for row in payload["channels"].values():
            require(isinstance(row,dict) and set(row)<=allowed and type(row.get("chat_id")) is int and row["chat_id"]<0,"invalid flight channel binding")
            ids.append(row["chat_id"])
            for key in ("title","username","last_attempt_status"):
                if key in row:require(isinstance(row[key],str) and len(row[key])<=512,"invalid channel metadata")
            for key in ("last_published_date","last_attempt_date","last_failure_alert_date"):
                if row.get(key) is not None:require(isinstance(row[key],str) and len(row[key])==10 and dt.date.fromisoformat(row[key]).isoformat()==row[key],"invalid channel date")
            if row.get("last_attempt_at") is not None:dt.datetime.fromisoformat(row["last_attempt_at"])
        require(len(set(ids))==2,"duplicate flight channel binding")
    except (ValueError,TypeError,KeyError):
        raise RuntimeError("invalid flight channel publication state") from None
    return hashlib.sha256(raw).hexdigest()

def inventory(root,work):
    root=root.resolve(strict=True)
    entries=[];snapshots={};scopes=[];hash_bytes=0;excluded=0
    state_hash=validate_channel_state(root)
    # Exact always-captured protected data/config; no old unit executable.
    for i,(rel,kind) in enumerate(EXACT.items()):
        p=file_at(root,rel);is_sql=rel.endswith((".db",".sqlite3"))
        row=descriptor(root,rel,kind,sqlite=is_sql);entries.append(row)
        if rel==CHANNEL_STATE:require(row["sha256"]==state_hash,"channel state changed after validation")
        hash_bytes+=row["size"];scopes.append({"path":"/"+rel,"kind":kind,"present":True,"baseline":row["baseline"]})
        if is_sql:snapshots[rel]=snapshot(p,work/f"sqlite-{i}.db")
    data=root/"opt/flight_bot/data"
    scopes.append({"path":"/opt/flight_bot/data","kind":"flight-data","present":data.is_dir(),"baseline":"1970-01-01T00:00:00Z"})
    if data.exists():
        require(data.is_dir() and data.resolve()==data,"unsafe flight data directory")
        for folder,dirs,names in os.walk(data,followlinks=False):
            dirs[:]=sorted(x for x in dirs if x not in {".git","node_modules",".venv","venv","__pycache__","cache","logs","releases","build","dist"} and not (Path(folder)/x).is_symlink())
            for n in sorted(names):
                p=Path(folder)/n;st=p.lstat()
                if not stat.S_ISREG(st.st_mode) or p.suffix.lower() in CODE_EXT or st.st_mode&0o111 or n.endswith(("-wal","-shm","-journal",".tmp",".lock",".pid")):
                    excluded+=1;continue
                with p.open("rb") as f:magic=f.read(16)
                if magic.startswith((b"\x7fELF",b"MZ",b"#!",b"\x00asm")):excluded+=1;continue
                rel=p.relative_to(root).as_posix();is_sql=magic==b"SQLite format 3\x00"
                row=descriptor(root,rel,"flight-data",sqlite=is_sql);entries.append(row);hash_bytes+=row["size"]
                if is_sql:snapshots[rel]=snapshot(p,work/f"sqlite-extra-{len(snapshots)}.db")
                require(len(entries)<=MAX_FILES and hash_bytes<=MAX_HASH,"bounded flight data exceeded")
    # Authoritative BandSync references derived from the consistent SQLite snapshot.
    db=snapshots["opt/bandsongbook-sync/sync.db"]
    with contextlib.closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:
        refs=c.execute("SELECT object_key,size_bytes,content_hash FROM audio_objects ORDER BY object_key").fetchall()
        counts={t:c.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in ("groups","group_members","audio_objects","group_audio_hash","pending_audio_uploads")}
    require(len(refs)<=MAX_FILES,"audio count bound")
    seen=set();cut=int(parse_time(CUTOFF).timestamp()*1e9)
    for key,size,h in refs:
        rel="opt/bandsongbook-sync/audio_objects/"+safe_rel(key).as_posix()
        require(rel not in seen and type(size) is int and size>=0 and isinstance(h,str) and re.fullmatch(r"[0-9a-f]{64}",h),"invalid audio reference")
        seen.add(rel);p=file_at(root,rel);st=p.stat()
        require(st.st_size==size,"audio size mismatch")
        row=descriptor(root,rel,"bandsync-audio",selected=st.st_mtime_ns>=cut,baseline=CUTOFF)
        require(row["sha256"]==h,"audio indexed hash mismatch")
        entries.append(row);hash_bytes+=size
        require(hash_bytes<=MAX_HASH and len(entries)<=MAX_FILES,"bounded audio hash exceeded")
    scopes.append({"path":"/opt/bandsongbook-sync/audio_objects","kind":"bandsync-audio","present":True,"baseline":CUTOFF})
    require(len({e["name"] for e in entries})==len(entries),"duplicate archive entry")
    selected=[r for r in entries if r["selected"]]
    require(sum(r["size"] for r in selected)<=MAX_DELTA,"bounded delta exceeded, do not truncate")
    return entries,snapshots,scopes,counts,hash_bytes,excluded
def check_host():
    p=subprocess.run(["/usr/sbin/ip","-j","-4","addr","show"],capture_output=True,text=True,check=True,timeout=10)
    require(HOST in {a.get("local") for x in json.loads(p.stdout) for a in x.get("addr_info",[])},"wrong source host")
def run_gate(here,mode):
    p=subprocess.run([sys.executable,str(here/"flight-bandsync-scoped-gate.py"),mode],capture_output=True,text=True,check=True,timeout=90)
    d=json.loads(p.stdout);require(d["pass"] is True and {x["unit"] for x in d["exact_units"]}==set(UNITS),"scoped gate failed")
    return d
def pg_snapshot(work):
    p=["/usr/sbin/runuser","-u","postgres","--"]
    # One authoritative local host PostgreSQL database only; never enumerate/dump others.
    check=subprocess.run(p+["psql","-XAt","-p","5432","-d","flight_bot","-v","ON_ERROR_STOP=1","-c","SELECT current_database()||':'||current_setting('port')"],capture_output=True,text=True,check=True,timeout=20)
    require(check.stdout.strip()=="flight_bot:5432","wrong Flight PostgreSQL database")
    dst=work/"flight_bot.dump"
    with dst.open("xb") as f:
        subprocess.run(p+["pg_dump","-p","5432","-Fc","--no-owner","--no-acl","--dbname=flight_bot"],stdout=f,stderr=subprocess.PIPE,check=True,timeout=900)
        f.flush();os.fsync(f.fileno())
    require(0<dst.stat().st_size<=MAX_DB,"bounded Flight dump exceeded")
    subprocess.run(["/usr/bin/pg_restore","-l",str(dst)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=120)
    return dst,{"cluster":"host-5432","database":"flight_bot","archive":"postgres/0/0.dump","sha256":hash_file(dst),"structural_check":"pg_restore-list"}
def archive_one(tar,p,name,manifest,sha_expected=None):
    require(not p.is_symlink() and p.is_file(),"invalid archive input")
    a=p.stat();sha=hash_file(p)
    if sha_expected is not None:require(sha==sha_expected,"source hash changed")
    info=tarfile.TarInfo(name);info.size=a.st_size;info.mode=0o600;info.mtime=int(a.st_mtime)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:tar.addfile(info,f)
    b=p.stat();require((a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_ino,b.st_size,b.st_mtime_ns) and hash_file(p)==sha,"archive source changed")
    manifest["entries"].append({"name":name,"size":info.size,"sha256":sha})
def seal_archive(here,root,output,gate,work):
    rows,snaps,scopes,counts,hash_bytes,excluded=inventory(root,work)
    dump,logical=pg_snapshot(work)
    stamp=output.name.split("final-")[1].split(".")[0]
    manifest={"format":4,"created_utc":stamp,"source":"ru188","scope":"independent Flight/BandSync quiesced final data-only delta; no MNEBY or old executable code","gate":gate,"scopes":scopes,"current_files":rows,"current_symlink_metadata":[],"entries":[],"postgresql":[logical],"sqlite_snapshots":["/"+x for x in snaps],"bandsync_counts":counts,"limitations":["Audio selected by baseline mtime; target MUST compare every current indexed reference SHA and size to authenticated prior baseline, fetch exact missing delta before activation.","No pending upload replay, no automatic deletion."],"excluded_nondata_or_transient":excluded}
    proc=subprocess.Popen([sys.executable,str(here/"mnebyvpn_seal.py"),"encrypt","--public-key",str(here/"mnebyvpn-recovery-public.pem"),"--output",str(output)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=proc.stdin,mode="w|gz",dereference=False) as tar:
            for row in sorted((x for x in rows if x["selected"]),key=lambda x:x["name"]):
                rel=row["name"].removeprefix("rootfs/")
                archive_one(tar,snaps.get(rel,file_at(root,rel)),row["name"],manifest,sha_expected=None if rel in snaps else row["sha256"])
            archive_one(tar,dump,logical["archive"],manifest,sha_expected=logical["sha256"])
            raw=json.dumps(manifest,sort_keys=True).encode();info=tarfile.TarInfo("MANIFEST.json");info.size=len(raw);info.mode=0o600;tar.addfile(info,io.BytesIO(raw))
        proc.stdin.close();require(proc.wait(timeout=300)==0,"MNEBAK encryption failed")
    except BaseException:
        if proc.poll() is None:proc.kill();proc.wait()
        output.unlink(missing_ok=True);raise
    return manifest,hash_bytes
def main():
    parser=argparse.ArgumentParser();parser.add_argument("--authorization",required=True,type=Path);args=parser.parse_args()
    phase="preflight";frozen=False
    try:
        os.umask(0o077);require(os.geteuid()==0,"root source required")
        require(args.authorization.is_file() and not args.authorization.is_symlink() and args.authorization.stat().st_size<=4096,"invalid authorization file")
        marker=json.loads(args.authorization.read_text());authorize(marker);check_host()
        here=Path(__file__).resolve().parent
        from cryptography.hazmat.primitives import serialization
        from mnebyvpn_seal import public_fp
        require(public_fp(serialization.load_pem_public_key((here/"mnebyvpn-recovery-public.pem").read_bytes()))==KEY_FP,"wrong MNEBAK recipient")
        # Gate and required inputs checked before any source stop.
        pre=run_gate(here,"--preflight")
        require(all(x["state"]=="active" for x in pre["exact_units"]),"source already stopped or partial; require independent recovery decision")
        for rel in EXACT:file_at(Path("/"),rel)
        base=Path("/var/backups/mnebyvpn-sealed");base.mkdir(mode=0o700,exist_ok=True)
        st=base.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,"unsafe destination")
        stamp=now().strftime("%Y%m%dT%H%M%SZ");output=base/(SOURCE+"-final-"+stamp+".tar.gz.mnebak");require(not output.exists(),"duplicate archive")
        phase="freeze";subprocess.run(["/usr/bin/systemctl","stop","--",*UNITS],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=180)
        frozen=True;after=run_gate(here,"--assert-stopped");phase="capture"
        gate={"schema_version":1,"source":SOURCE,"quiesced_at":now().isoformat().replace("+00:00","Z"),"target_ready":True,"operator_approved":True,"no_dual_writers":True,"stopped_systemd":list(UNITS),"stopped_docker":[]}
        with tempfile.TemporaryDirectory(prefix="flight-bandsync-final-",dir="/var/tmp") as folder:
            manifest,hash_bytes=seal_archive(here,Path("/"),output,gate,Path(folder))
        phase="final-gate";run_gate(here,"--assert-stopped")
        print(json.dumps({"backup_filename":output.name,"ciphertext_sha256":hash_file(output),"ciphertext_bytes":output.stat().st_size,"recipient_fingerprint":KEY_FP,"postgresql_databases":1,"bandsync_counts":manifest["bandsync_counts"],"current_file_inventory":len(manifest["current_files"]),"delta_file_entries":len(manifest["entries"]),"hash_bytes":hash_bytes,"quiesced_writers_rechecked":True,"ciphertext_only":True},sort_keys=True))
        return 0
    except Exception:
        print(json.dumps({"SCOPED_FINAL_CAPTURE_BLOCKED":True,"phase":phase,"freeze_completed":frozen,"no_automatic_restart":True}),file=sys.stderr)
        return 2
if __name__=="__main__":raise SystemExit(main())

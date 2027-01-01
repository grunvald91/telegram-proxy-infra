#!/usr/bin/env python3
"""Read-only service data/config/logical DB backup; encrypt before transport.
Only trusted GitHub script executes. No legacy service code is run or restored.
"""
import argparse,datetime as dt,hashlib,io,json,os,pathlib,re,sqlite3,stat,subprocess,sys,tarfile,tempfile
from pathlib import Path
KEY_FP="474f0a9f39ac67c3a51492ea715d0e25e86651260c5c75526d05e270646ae451"
TARGETS={"servgo155":"155.212.162.47","ru188":"188.120.254.223"}
APP_PREFIXES=("ai_growth","servgo","booking","bandbook","bandsong","eunoia","dsh","sushef","elitles","flight","aviation","mneby","telemt","mtproxy","mtproto","xray","hysteria","tproxy","digital-hub","digital_hub","grunvald","psiholog","awg","amnezia","wireguard","caddy")
SKIP={".git",".cache","node_modules",".venv","venv","__pycache__",".npm",".cargo",".rustup","releases","build","dist","target","logs","cache"}
DATA={"data","storage","uploads","media","content","state","database","databases","db","photos","files","private","secrets"}
CONFIG_SUFFIX={".json",".yaml",".yml",".toml",".conf",".ini",".cfg",".env",".service",".socket",".timer",".pem",".key",".crt",".sql",".db",".sqlite",".sqlite3"}
MAX_FILES=100000
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def hash_file(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()
def call(args,*,timeout=30):
    result=subprocess.run(args,check=True,capture_output=True,text=True,timeout=timeout)
    return result.stdout
def root_scope():
    explicit=[Path("/etc/nginx"),Path("/etc/systemd/system"),Path("/etc/letsencrypt")]
    for parent in (Path("/opt"),Path("/var/lib"),Path("/var/www"),Path("/srv"),Path("/root")):
        if parent.is_dir():
            for p in parent.iterdir():
                if p.name.lower().startswith(APP_PREFIXES) and not p.is_symlink() and p.is_dir():explicit.append(p)
    for p in Path("/etc").iterdir():
        if p.name.lower().startswith(APP_PREFIXES) and (p.is_file() or p.is_dir()) and not p.is_symlink():explicit.append(p)
    volumes, _ = docker_volume_scope()
    explicit.extend(volumes)
    return sorted(set(p for p in explicit if p.exists() and not p.is_symlink() and (p.is_dir() or p.is_file())))
def docker_volume_scope():
    paths=[];inventory=[]
    try: names=call(["/usr/bin/docker","volume","ls","--format","{{.Name}}"]).splitlines()
    except (FileNotFoundError,subprocess.CalledProcessError):return paths,inventory
    for name in sorted(set(names)):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,200}",name):continue
        try: fields=call(["/usr/bin/docker","volume","inspect","--format","{{.Driver}}\t{{.Mountpoint}}",name]).strip().split("\t")
        except subprocess.CalledProcessError:
            inventory.append({"name":name,"status":"inspect_failed"});continue
        if len(fields)!=2:
            inventory.append({"name":name,"status":"invalid_metadata"});continue
        driver,mount=fields
        expected=Path("/var/lib/docker/volumes")/name/"_data";path=Path(mount)
        # Never copy live storage-engine files. Logical PostgreSQL handled separately.
        if re.search(r"(postgres|pgdata|pg_data|pg-data|redis|qdrant|mysql|mariadb|mongo|elastic)",name,re.I):
            status="engine_volume_excluded"
        elif driver!="local" or path!=expected or path.is_symlink() or not path.is_dir() or path.resolve()!=expected:
            status="nonstandard_volume_review"
        elif any((path/x).exists() for x in ("PG_VERSION","base","pg_wal","dump.rdb","appendonlydir","collections","WiredTiger","ibdata1")):
            status="engine_volume_excluded"
        elif name.lower().startswith(APP_PREFIXES):
            # Explicit application-owned non-engine volume. SQLite handled by backup API.
            paths.append(path);status="application_data_selected"
        else:
            status="unclassified_volume_review"
        inventory.append({"name":name,"driver":driver,"mount":str(path),"status":status})
    return paths,inventory
def service_inventory():
    out=[]
    try: rows=call(["/usr/bin/systemctl","list-unit-files","--type=service","--no-legend","--no-pager"]).splitlines()
    except (FileNotFoundError,subprocess.CalledProcessError):return out
    for line in rows:
        fields=line.split()
        if fields and fields[0].lower().startswith(APP_PREFIXES):out.append({"unit":fields[0],"state":fields[1] if len(fields)>1 else "unknown"})
    return out
def target_check(name):
    expected=TARGETS[name]
    addresses={a.get("local") for i in json.loads(call(["/usr/sbin/ip","-j","-4","addr","show"])) for a in i.get("addr_info",[])}
    require(expected in addresses,"wrong source host")
def include(root,path):
    relative=path.relative_to(root)
    if str(root).startswith("/etc/") or str(root).startswith("/var/lib/docker/volumes/"):return True
    lower=path.name.lower()
    return lower==".env" or lower.startswith(".env.") or lower.endswith((".db-wal",".sqlite-wal",".sqlite3-wal","-wal","-shm","-journal")) or path.suffix.lower() in CONFIG_SUFFIX or bool(DATA.intersection(x.lower() for x in relative.parts[:-1]))
def entries(roots):
    result=[]
    for root in roots:
        if root.is_file():result.append(root);continue
        for folder,dirs,files in os.walk(root,followlinks=False):
            dirs[:]=sorted(x for x in dirs if x.lower() not in SKIP)
            for n in dirs+sorted(files):
                p=Path(folder)/n
                st=p.lstat()
                if stat.S_ISLNK(st.st_mode) and include(root,p):result.append(p)
                elif stat.S_ISREG(st.st_mode) and include(root,p):result.append(p)
            require(len(result)<=MAX_FILES,"file count limit")
    return sorted(set(result))
def pg_cmds():
    clusters=[]
    try:
        out=call(["/usr/bin/pg_lsclusters","--no-header"])
        for line in out.splitlines():
            fields=line.split()
            if len(fields)>=4 and fields[3]=="online" and fields[2].isdigit():
                port=fields[2];base=["/usr/sbin/runuser","-u","postgres","--"]
                clusters.append(("host-"+port,base+["psql","-p",port,"-d","postgres","-XAt"],lambda db,b=base,p=port:b+["pg_dump","-p",p,"-Fc","--dbname="+db],base+["pg_dumpall","-p",port,"--globals-only"],base+["pg_restore","-l"]))
    except (FileNotFoundError,subprocess.CalledProcessError):pass
    try:
        out=call(["/usr/bin/docker","ps","--format","{{.Names}}\t{{.Image}}"])
        for line in out.splitlines():
            fields=line.split("\t")
            if len(fields)!=2 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}",fields[0]):continue
            name,image=fields
            if not re.match(r"^(?:docker\.io/(?:library/)?)?postgres(?::|@|$)",image):continue
            base=["/usr/bin/docker","exec","-i",name]
            psql=base+["sh","-c",'exec psql -XAt -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgres}"']
            dump=lambda db,b=base:b+["sh","-c",'exec pg_dump -Fc -U "${POSTGRES_USER:-postgres}" --dbname="$1"',"_",db]
            globals_cmd=base+["sh","-c",'exec pg_dumpall -U "${POSTGRES_USER:-postgres}" --globals-only']
            clusters.append(("docker-"+name,psql,dump,globals_cmd,base+["pg_restore","-l"]))
    except (FileNotFoundError,subprocess.CalledProcessError):pass
    return clusters
def run_dump(args,path):
    with path.open("xb") as f:
        subprocess.run(args,stdout=f,stderr=subprocess.PIPE,check=True,timeout=900)
        f.flush();os.fsync(f.fileno())
    require(path.stat().st_size>0,"empty database dump")
def pg_snapshots(work):
    out=[];inventory=[]
    q="SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY datname;"
    for i,(name,psql,dump,globals_cmd,restore) in enumerate(pg_cmds()):
        rows=subprocess.run(psql,input=q+"\n",capture_output=True,text=True,check=True,timeout=20).stdout.splitlines()
        require(rows and len(rows)<=100 and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",x) for x in rows),"invalid database inventory")
        glob=work/f"pg-{i}-globals.sql";run_dump(globals_cmd,glob);out.append((glob,"postgres/"+str(i)+"/globals.sql"))
        for j,db in enumerate(rows):
            dst=work/f"pg-{i}-{j}.dump";run_dump(dump(db),dst)
            with dst.open("rb") as source:
                subprocess.run(restore,stdin=source,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=120)
            out.append((dst,"postgres/"+str(i)+"/"+str(j)+".dump"));inventory.append({"cluster":name,"database":db,"archive":"postgres/"+str(i)+"/"+str(j)+".dump","sha256":hash_file(dst),"structural_check":"pg_restore-list"})
    return out,inventory
def sqlite_snapshots(paths,work):
    out={}
    for i,p in enumerate(paths):
        if p.is_symlink() or not p.is_file():continue
        with p.open("rb") as f:magic=f.read(16)
        if magic!=b"SQLite format 3\x00":continue
        dst=work/f"sqlite-{i}.db"
        with sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=30) as src,sqlite3.connect(dst) as db:
            src.backup(db)
            require(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)],"SQLite integrity failed")
        out[p]=dst
    return out
def archive_one(tar,path,name,manifest,original=None):
    st=path.stat();sha=hash_file(path);info=tar.gettarinfo(str(path),arcname=name)
    require(info.isreg(),"nonregular archive source")
    if original:
        meta=original.stat();info.uid=meta.st_uid;info.gid=meta.st_gid;info.mode=stat.S_IMODE(meta.st_mode)
    with path.open("rb") as f:tar.addfile(info,f)
    after=path.stat();require((st.st_size,st.st_mtime_ns,st.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino) and hash_file(path)==sha,"source changed during backup")
    manifest["entries"].append({"name":name,"size":info.size,"sha256":sha})
def backup(name,here):
    os.umask(0o077);target_check(name)
    from cryptography.hazmat.primitives import serialization
    from mnebyvpn_seal import public_fp
    require(public_fp(serialization.load_pem_public_key((here/"mnebyvpn-recovery-public.pem").read_bytes()))==KEY_FP,"wrong recovery key")
    roots=root_scope();paths=entries(roots)
    base=Path("/var/backups/mnebyvpn-sealed");base.mkdir(mode=0o700,parents=False,exist_ok=True)
    st=base.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,"unsafe backup directory")
    stamp=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output=base/(name+"-supplement-"+stamp+".tar.gz.mnebak")
    _, volume_inventory=docker_volume_scope()
    manifest={"format":3,"created_utc":stamp,"source":name,"scope":"configuration and application data only; old code not trusted","roots":[str(p) for p in roots],"entries":[],"postgresql":[],"sqlite_snapshots":[],"limitations":[],"docker_volumes":volume_inventory,"service_inventory":service_inventory()}
    for item in volume_inventory:
        if item["status"] in {"inspect_failed","invalid_metadata","nonstandard_volume_review","unclassified_volume_review"}:manifest["limitations"].append("Docker volume requires review: "+item["name"])
        elif item["status"]=="engine_volume_excluded" and not re.search(r"(postgres|pgdata|pg_data|pg-data)",item["name"],re.I):manifest["limitations"].append("Engine-specific snapshot needed: "+item["name"])
    with tempfile.TemporaryDirectory(prefix="migration-data-",dir="/var/tmp") as folder:
        work=Path(folder);dumps,logical=pg_snapshots(work);manifest["postgresql"]=logical
        if not logical:manifest["limitations"].append("No accessible PostgreSQL cluster detected; verify source topology.")
        for engine in ("mysql","redis","mongodb"):
            p=Path("/var/lib")/engine
            if p.is_dir() and any(p.iterdir()):manifest["limitations"].append("Logical backup required for "+engine)
        snaps=sqlite_snapshots(paths,work);manifest["sqlite_snapshots"]=[str(p) for p in snaps]
        proc=subprocess.Popen([sys.executable,str(here/"mnebyvpn_seal.py"),"encrypt","--public-key",str(here/"mnebyvpn-recovery-public.pem"),"--output",str(output)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=proc.stdin,mode="w|gz",dereference=False) as tar:
                for p in paths:
                    if any(str(p)==str(db)+suffix for db in snaps for suffix in ("-wal","-shm","-journal")):continue
                    name_in="rootfs/"+str(p).lstrip("/")
                    if p.is_symlink():
                        manifest["entries"].append({"name":name_in,"symlink":os.readlink(p)})
                    else:archive_one(tar,snaps.get(p,p),name_in,manifest,original=p if p in snaps else None)
                for p,n in dumps:archive_one(tar,p,n,manifest)
                raw=json.dumps(manifest,sort_keys=True).encode();info=tarfile.TarInfo("MANIFEST.json");info.size=len(raw);info.mode=0o600;tar.addfile(info,io.BytesIO(raw))
            proc.stdin.close();require(proc.wait(timeout=300)==0,"encryption failed")
        except BaseException:
            if proc.poll() is None:proc.kill();proc.wait()
            output.unlink(missing_ok=True);raise
    # Receipt contains no user data or database names. Ciphertext stays on source.
    result={"backup_filename":output.name,"ciphertext_sha256":hash_file(output),"ciphertext_bytes":output.stat().st_size,"recipient_fingerprint":KEY_FP,"postgresql_databases":len(logical),"sqlite_snapshots":len(snaps),"file_count":len(manifest["entries"]),"limitations_count":len(manifest["limitations"]),"service_units_detected":len(manifest["service_inventory"]),"docker_volumes_detected":len(volume_inventory),"docker_app_volumes_selected":sum(x["status"]=="application_data_selected" for x in volume_inventory),"ciphertext_only":True}
    print(json.dumps(result,sort_keys=True),flush=True)
def main():
    p=argparse.ArgumentParser();p.add_argument("--source",choices=sorted(TARGETS),required=True);a=p.parse_args()
    try:require(os.geteuid()==0,"root source needed");backup(a.source,Path(__file__).resolve().parent);return 0
    except Exception:print("MIGRATION_SEALED_BACKUP_BLOCKED=true",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())

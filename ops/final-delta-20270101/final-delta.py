#!/usr/bin/env python3
"""Read-only service data/config/logical DB backup; encrypt before transport.
Only trusted GitHub script executes. No legacy service code is run or restored.
"""
import argparse,datetime as dt,hashlib,io,json,os,pathlib,re,sqlite3,stat,subprocess,sys,tarfile,tempfile
from pathlib import Path
KEY_FP="474f0a9f39ac67c3a51492ea715d0e25e86651260c5c75526d05e270646ae451"
TARGETS={"servgo155":"155.212.162.47","ru188":"188.120.254.223","eunoia157":"157.22.203.28"}
APP_PREFIXES=("ai_growth","servgo","booking","bandbook","bandsong","eunoia","dsh","sushef","elitles","flight","aviation","mneby","telemt","mtproxy","mtproto","xray","hysteria","tproxy")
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
# Explicit data/config roots only; no old app release/code tree copied.
BASELINES={
"servgo155":[("/var/lib/docker/volumes/ai-growth-os_company_products/_data","2027-01-01T12:46:51Z","product"),("/var/lib/servgo-owner-mail","2027-01-01T13:05:23Z","mail"),("/var/lib/servgo-photo-cache","2027-01-01T13:05:23Z","media"),("/tmp/servgo-photo-cache","2027-01-01T13:05:23Z","media"),("/opt/booking_bot/webapp/static/media_cache","2027-01-01T13:05:23Z","media"),("/opt/ai_growth_os/current/services/booking_bot/webapp/static/media_cache","2027-01-01T13:05:23Z","media"),("/var/mail","2027-01-01T13:05:23Z","mail"),("/var/vmail","2027-01-01T13:05:23Z","mail"),("/etc/servgo","2027-01-01T13:05:23Z","config"),("/etc/postfix","2027-01-01T13:05:23Z","config"),("/etc/dovecot","2027-01-01T13:05:23Z","config"),("/etc/opendkim","2027-01-01T13:05:23Z","config"),("/opt/ai_growth_os/.env","2027-01-01T13:05:23Z","config"),("/opt/booking_bot/.env","2027-01-01T13:05:23Z","config"),("/opt/ai_growth_os/deploy/servgo_sso.env","2027-01-01T13:05:23Z","config"),("/opt/ai_growth_os/deploy/booking_mcp.env","2027-01-01T13:05:23Z","config"),("/opt/ai_growth_os/deploy/voice_api_key.env","2027-01-01T13:05:23Z","config")],
"ru188":[("/etc/mnebydns","2027-01-01T12:01:05Z","dns"),("/etc/telemt","2027-01-01T12:01:05Z","config"),("/etc/mnebyvpn","2027-01-01T12:01:05Z","config"),("/etc/wireguard","2027-01-01T12:01:05Z","config"),("/etc/amneziawg","2027-01-01T12:01:05Z","config"),("/etc/nginx","2027-01-01T12:01:05Z","config"),("/etc/letsencrypt","2027-01-01T12:01:05Z","config"),("/var/lib/mnebyvpn","2027-01-01T12:01:05Z","state"),("/var/lib/mnebyvpn-nodekit","2027-01-01T12:01:05Z","state"),("/opt/mnebyvpn/.env","2027-01-01T12:01:05Z","config"),("/opt/mtproto/config.toml","2027-01-01T12:01:05Z","config"),("/opt/mtproto-canary","2027-01-01T12:01:05Z","config")],
"eunoia157":[("/opt/eunoia/.env.production","2027-01-01T06:28:14Z","config"),("/opt/eunoia/.env","2027-01-01T06:28:14Z","config"),("/opt/eunoia/data","2027-01-01T06:28:14Z","data"),("/opt/eunoia/psiholog-v-karmane/data","2027-01-01T06:28:14Z","data"),("/opt/eunoia/psiholog-v-karmane/.env","2027-01-01T06:28:14Z","config"),("/var/lib/docker/volumes/eunoia_uploads_data/_data","2027-01-01T06:28:14Z","data"),("/var/lib/docker/volumes/eunoia_qdrant_data/_data","2027-01-01T06:28:14Z","qdrant"),("/var/lib/docker/volumes/eunoia_dkim_keys/_data","2027-01-01T06:28:14Z","config"),("/srv/dsh-agent/state","2027-01-01T12:41:44Z","state"),("/srv/dsh-agent/config","2027-01-01T12:41:44Z","config")]}
EXTRA_BASELINES={"servgo155":[["/opt/bandsongbook-sync/sync.db","1970-01-01T00:00:00Z","legacy-state"],["/opt/id-bot/stats.db","1970-01-01T00:00:00Z","legacy-state"],["/root/mlm_bot/.env","1970-01-01T00:00:00Z","legacy-config"],["/root/mlm_bot/.env.production","1970-01-01T00:00:00Z","legacy-config"],["/etc/booking-web-api/mnebyvpn-mail.env","1970-01-01T00:00:00Z","config"],["/etc/servgo-mail-push.env","1970-01-01T00:00:00Z","config"],["/etc/nginx/.htpasswd-growth-studio","1970-01-01T00:00:00Z","config"]],"ru188":[["/opt/bandsongbook-sync/sync.db","1970-01-01T00:00:00Z","legacy-state"],["/opt/bandsongbook-sync/.env","1970-01-01T00:00:00Z","legacy-config"],["/opt/flight_bot/.env","1970-01-01T00:00:00Z","legacy-config"],["/etc/flight-bot/airlabs.env","1970-01-01T00:00:00Z","legacy-config"],["/opt/flight_bot/private_cache/discovery.sqlite3","1970-01-01T00:00:00Z","legacy-state"],["/opt/flight_bot/data","1970-01-01T00:00:00Z","legacy-state"],["/opt/mishkin-krd-bot/settings.env","1970-01-01T00:00:00Z","legacy-config"],["/opt/mishkin-krd-bot/data/bot.sqlite3","1970-01-01T00:00:00Z","legacy-state"],["/opt/wb-ozon-avito-bot/.env","1970-01-01T00:00:00Z","legacy-config"],["/root/mnebyvpn-controller/config/awg-delivery.env","1970-01-01T00:00:00Z","config"],["/root/mnebyvpn-controller/config/fi-dns-meter.env","1970-01-01T00:00:00Z","config"],["/root/mnebyvpn-controller/config/fi-dns-publisher.env","1970-01-01T00:00:00Z","config"]],"eunoia157":[["/srv/dsh-agent/.dsh/.env","1970-01-01T00:00:00Z","config"]]}
EXTRA_BASELINES["servgo155"].extend([["/var/spool/postfix/"+d,"1970-01-01T00:00:00Z","mail-queue-quarantine"] for d in ("active","incoming","deferred","hold","maildrop","defer","bounce","trace","flush")])
EXTRA_BASELINES["servgo155"].extend([["/opt/sto_money/data/sto.db","1970-01-01T00:00:00Z","legacy-state"],["/opt/sto_money/keys/inbox_key.pem","1970-01-01T00:00:00Z","legacy-config"],["/etc/nginx/sto_money/htpasswd","1970-01-01T00:00:00Z","legacy-config"],["/opt/grunvald-form/.env","1970-01-01T00:00:00Z","legacy-config"],["/root/cityservice_start_bot/.env","1970-01-01T00:00:00Z","legacy-config"],["/opt/sochi-concierge/.env","1970-01-01T00:00:00Z","legacy-config"],["/opt/sushef/.env","1970-01-01T00:00:00Z","legacy-config"]])
EXTRA_BASELINES["ru188"].extend([["/etc/flight-bot-profile.key","1970-01-01T00:00:00Z","legacy-config"],["/opt/mnebyvpn/bot/provisioner.key","1970-01-01T00:00:00Z","config"]])
for source,extra in EXTRA_BASELINES.items():BASELINES[source]=extra+BASELINES[source]
CODE_EXT={".sh",".bash",".zsh",".py",".pyc",".js",".mjs",".cjs",".ts",".tsx",".jsx",".php",".rb",".pl",".go",".rs",".c",".h",".cpp",".java",".class",".jar",".dll",".so",".dylib",".exe",".msi",".bat",".cmd",".ps1",".wasm"}
MAX_HASH_BYTES=4*1024**3
MAX_DELTA_BYTES=768*1024**2
MAX_DB_BYTES=512*1024**2
SAFE_WRITER=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,100}")
REQUIRED_SYSTEMD={
"servgo155":{"bandsongbook-sync.service","booking-bot-relay89.service","booking-bot.service","booking-web-api.service","cityservice_start_bot.service","dovecot.service","id-bot.service","mlm_bot.service","postfix@-.service","servgo-mail-worker.service","servgo-promo-web.service","sto-money.service","grunvald-form.service","sochi-concierge-web.service","elitles-tg-proxy.service"},
"ru188":{"bandsongbook-sync.service","flight-bot.service","flight-passenger-web.service","mnebyvpn-awg-delivery.service","mnebyvpn-by-de-dns-meter.service","mnebyvpn-fi-dns-meter.service","mnebyvpn-fi-dns-publisher.service","mnebyvpn-fi-dns-reverse.service","mnebyvpn-owner-telemt-tunnel.service"},
"eunoia157":{"dsh-superagent.service"}}
REQUIRED_DOCKER={
"servgo155":{"ai-growth-os-api-1","ai-growth-os-telegram-1","ai-growth-os-worker-1","sushef-bot-1"},
"ru188":{"mnebyvpn-bot-info","mnebyvpn-dns-mtproxy-bonus-worker","mnebyvpn-purchase-notices","mnebyvpn-stage-web","mnebyvpn-vpn-worker","mnebydns-personal-dot","mnebydns-personal-dot-private","mnebydns-personal-dot-private-previous-20261117"},
"eunoia157":{"eunoia-backend-1","eunoia-mail-1","eunoia-qdrant-1"}}

def parse_time(v):
    require(isinstance(v,str) and v.endswith("Z"),"UTC gate time required")
    return dt.datetime.fromisoformat(v.replace("Z","+00:00"))
def gate_check(name,path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=16000,"missing bounded gate")
    g=json.loads(path.read_text())
    require(set(g)=={"schema_version","source","quiesced_at","target_ready","operator_approved","no_dual_writers","stopped_systemd","stopped_docker"} and g["schema_version"]==1 and g["source"]==name and g["target_ready"] is True and g["operator_approved"] is True and g["no_dual_writers"] is True,"invalid cutover gate")
    now=dt.datetime.now(dt.timezone.utc);age=(now-parse_time(g["quiesced_at"])).total_seconds()
    require(-30<=age<=900,"stale or future quiesce gate")
    require(isinstance(g["stopped_systemd"],list) and isinstance(g["stopped_docker"],list) and 1<=len(g["stopped_systemd"])+len(g["stopped_docker"])<=100,"explicit stopped writer inventory required")
    require(REQUIRED_SYSTEMD[name].issubset(set(g["stopped_systemd"])) and REQUIRED_DOCKER[name].issubset(set(g["stopped_docker"])),"full-host final gate omits known active writer")
    for u in g["stopped_systemd"]:
        require(isinstance(u,str) and SAFE_WRITER.fullmatch(u) and u.endswith(".service"),"invalid service name")
        r=subprocess.run(["/usr/bin/systemctl","is-active",u],capture_output=True,text=True,timeout=10)
        require(r.stdout.strip() in {"inactive","failed"},"listed writer still active or unverified")
    for c in g["stopped_docker"]:
        require(isinstance(c,str) and SAFE_WRITER.fullmatch(c),"invalid container name")
        require(call(["/usr/bin/docker","inspect","--format","{{.State.Running}}",c]).strip()=="false","listed container writer still active")
    retired={"ru188":("mishkin-krd-bot.service","wb-ozon-avito-bot.service","dating_bot.service"),"servgo155":("sochi-concierge.service",),"eunoia157":()}
    for u in retired[name]:
        r=subprocess.run(["/usr/bin/systemctl","is-active",u],capture_output=True,text=True,timeout=10)
        require(r.stdout.strip() in {"inactive","unknown"},"retired bot unexpectedly active")
    if name=="servgo155":
        require(call(["/usr/bin/docker","inspect","--format","{{.State.Running}}","elitlesbot_app"]).strip()=="false","retired Elitles bot unexpectedly active")
    return g
def extra_mail_mounts(name):
    if name!="eunoia157":return []
    result=[]
    mounts=json.loads(call(["/usr/bin/docker","inspect","--format","{{json .Mounts}}","eunoia-mail-1"]))
    allowed={"/etc/postfix":"mail-config-reference","/var/spool/postfix":"mail-queue-quarantine"}
    for m in mounts:
        if m.get("Destination") not in allowed:continue
        source=m.get("Source","")
        require(m.get("Type")=="volume" and m.get("Driver")=="local" and re.fullmatch(r"/var/lib/docker/volumes/[A-Za-z0-9_.-]+/_data",source),"unexpected mail mount")
        result.append((source,"1970-01-01T00:00:00Z",allowed[m["Destination"]]))
    return result
def service_reference_scopes(name):
    return [("/etc/systemd/system/"+u,"1970-01-01T00:00:00Z","legacy-unit-config-reference") for u in sorted(REQUIRED_SYSTEMD[name])]
def band_audio_scopes(name):
    if name!="ru188":return [],{}
    root=Path("/opt/bandsongbook-sync/audio_objects");dbpath=Path("/opt/bandsongbook-sync/sync.db")
    require(root.is_dir() and not root.is_symlink() and dbpath.is_file() and not dbpath.is_symlink(),"BandSync authoritative source missing")
    with sqlite3.connect(dbpath.as_uri()+"?mode=ro",uri=True,timeout=30) as db:
        rows=db.execute("SELECT object_key,size_bytes,content_hash FROM audio_objects ORDER BY object_key").fetchall()
    require(1<=len(rows)<=10000,"BandSync object count bound")
    result=[];expected={};total=0
    for key,bytes_,sha in rows:
        rel=Path(key);p=root/rel
        require(not rel.is_absolute() and ".." not in rel.parts and re.fullmatch(r"[A-Za-z0-9_./-]{1,300}",key) and re.fullmatch(r"[0-9a-f]{64}",sha),"invalid BandSync reference")
        require(p.resolve()==p and p.is_file() and not p.is_symlink() and p.stat().st_size==bytes_ and str(p) not in expected,"BandSync exact object missing or changed")
        total+=bytes_;require(total<=3*1024**3,"BandSync object bound")
        expected[str(p)]=sha;result.append((str(p),"2027-01-01T14:54:08Z","bandsync-audio"))
    return result,expected
def selected_files(name):
    inventory={};links=[];scopes=[];hash_bytes=0;excluded=0
    audio_scopes,audio_expected=band_audio_scopes(name)
    for path,since,kind in BASELINES[name]+extra_mail_mounts(name)+service_reference_scopes(name)+audio_scopes:
        root=Path(path);cut=parse_time(since).timestamp()
        if not root.exists() or root.is_symlink():
            scopes.append({"path":path,"baseline":since,"kind":kind,"present":False});continue
        scopes.append({"path":path,"baseline":since,"kind":kind,"present":True})
        items=[]
        if root.is_file():items=[root]
        else:
            for folder,dirs,files in os.walk(root,followlinks=False):
                dirs[:]=sorted(x for x in dirs if x not in {".git","node_modules",".venv","__pycache__",".cache","releases","build","dist"} and not (Path(folder)/x).is_symlink())
                items.extend(Path(folder)/x for x in files)
        for p in items:
            st=p.lstat();n="rootfs/"+str(p).lstrip("/")
            if n in inventory:continue
            if stat.S_ISLNK(st.st_mode):links.append({"name":n,"symlink":os.readlink(p)});continue
            if not stat.S_ISREG(st.st_mode):excluded+=1;continue
            if kind=="mail-queue-quarantine" and not re.fullmatch(r"[A-Za-z0-9]{5,64}",p.name):excluded+=1;continue
            if p.suffix.lower() in CODE_EXT or (st.st_mode&0o111 and kind!="mail-queue-quarantine") or p.name.lower().endswith((".lock",".pid",".tmp","-wal","-shm","-journal")) or p.name==".lock":excluded+=1;continue
            hash_bytes+=st.st_size;require(hash_bytes<=MAX_HASH_BYTES and len(inventory)<=MAX_FILES,"bounded source hash scope exceeded")
            h=hash_file(p)
            if kind=="bandsync-audio":require(h==audio_expected[str(p)],"BandSync indexed object hash mismatch")
            after=p.stat();require((st.st_ino,st.st_size,st.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns),"source changed after quiesce")
            with p.open("rb") as f:magic=f.read(16)
            if magic.startswith((b"\x7fELF",b"MZ",b"#!",b"\x00asm")):excluded+=1;continue
            sqlite=magic==b"SQLite format 3\x00"
            changed=st.st_mtime>=cut or sqlite or (kind=="dns" and re.fullmatch(r"policy[A-Za-z0-9_.-]*\.json",p.name))
            inventory[n]={"name":n,"size":st.st_size,"sha256":h,"mtime_ns":st.st_mtime_ns,"kind":kind,"baseline":since,"selected":changed,"sqlite":sqlite}
    return inventory,links,scopes,hash_bytes,excluded
def target_check(name):
    expected=TARGETS[name]
    addresses={a.get("local") for i in json.loads(call(["/usr/sbin/ip","-j","-4","addr","show"])) for a in i.get("addr_info",[])}
    require(expected in addresses,"wrong source host")
def include(root,path):
    relative=path.relative_to(root)
    if root.parts[:2]==("/","etc") or str(root).startswith("/etc/"):return True
    lower=path.name.lower()
    return lower==".env" or lower.startswith(".env.") or lower.endswith((".db-wal",".sqlite-wal",".sqlite3-wal","-wal","-shm","-journal")) or path.suffix.lower() in CONFIG_SUFFIX or bool(DATA.intersection(x.lower() for x in relative.parts[:-1]))
def entries(roots):
    result=[]
    for root in roots:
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
def backup(name,here,gate_path):
    os.umask(0o077);require(os.geteuid()==0,"root source required");target_check(name);gate=gate_check(name,gate_path)
    from cryptography.hazmat.primitives import serialization
    from mnebyvpn_seal import public_fp
    require(public_fp(serialization.load_pem_public_key((here/"mnebyvpn-recovery-public.pem").read_bytes()))==KEY_FP,"wrong recovery key")
    inventory,links,scopes,hash_bytes,excluded=selected_files(name)
    selected=[Path("/"+n.removeprefix("rootfs/")) for n,e in inventory.items() if e["selected"]]
    require(sum(inventory["rootfs/"+str(p).lstrip("/")]["size"] for p in selected)<=MAX_DELTA_BYTES,"bounded file delta exceeded; do not truncate")
    base=Path("/var/backups/mnebyvpn-sealed");base.mkdir(mode=0o700,exist_ok=True)
    st=base.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,"unsafe backup directory")
    stamp=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ");output=base/(name+"-final-delta-"+stamp+".tar.gz.mnebak")
    manifest={"format":4,"created_utc":stamp,"source":name,"scope":"quiesced final data-only delta; full logical PostgreSQL; current file hash inventory; no old executable code","gate":gate,"scopes":scopes,"current_files":list(inventory.values()),"current_symlink_metadata":links,"entries":[],"postgresql":[],"sqlite_snapshots":[],"limitations":["Compare current file hashes/path inventory against prior authenticated full backups; no automatic deletion. If unchanged-by-mtime content hash differs, fetch exact missing data before cutover. Qdrant raw data requires stopped engine or rebuild from authoritative data. DSH work/repo code not copied."],"excluded_nondata_or_transient":excluded}
    with tempfile.TemporaryDirectory(prefix="migration-final-delta-",dir="/var/tmp") as folder:
        work=Path(folder);dumps,logical=pg_snapshots(work);require(logical,"no logical PostgreSQL backup detected")
        require(sum(p.stat().st_size for p,n in dumps)<=MAX_DB_BYTES,"bounded PostgreSQL dump exceeded")
        manifest["postgresql"]=logical
        snaps=sqlite_snapshots(selected,work);manifest["sqlite_snapshots"]=[str(p) for p in snaps]
        proc=subprocess.Popen([sys.executable,str(here/"mnebyvpn_seal.py"),"encrypt","--public-key",str(here/"mnebyvpn-recovery-public.pem"),"--output",str(output)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=proc.stdin,mode="w|gz",dereference=False) as tar:
                for p in sorted(selected):
                    n="rootfs/"+str(p).lstrip("/")
                    if p not in snaps:require(hash_file(p)==inventory[n]["sha256"],"file changed since final inventory")
                    archive_one(tar,snaps.get(p,p),n,manifest,original=p if p in snaps else None)
                for p,n in dumps:archive_one(tar,p,n,manifest)
                raw=json.dumps(manifest,sort_keys=True).encode();info=tarfile.TarInfo("MANIFEST.json");info.size=len(raw);info.mode=0o600;tar.addfile(info,io.BytesIO(raw))
            proc.stdin.close();require(proc.wait(timeout=300)==0,"encryption failed")
        except BaseException:
            if proc.poll() is None:proc.kill();proc.wait()
            output.unlink(missing_ok=True);raise
    # Recheck listed writers remain stopped at completion: no silent overlap.
    gate_check(name,gate_path)
    print(json.dumps({"backup_filename":output.name,"ciphertext_sha256":hash_file(output),"ciphertext_bytes":output.stat().st_size,"recipient_fingerprint":KEY_FP,"postgresql_databases":len(logical),"sqlite_snapshots":len(snaps),"delta_file_entries":len(selected),"current_file_inventory":len(inventory),"hash_bytes":hash_bytes,"excluded_nondata_or_transient":excluded,"ciphertext_only":True,"quiesced_writers_rechecked":True},sort_keys=True),flush=True)
def main():
    p=argparse.ArgumentParser();p.add_argument("--source",choices=sorted(TARGETS),required=True);p.add_argument("--gate",required=True,type=Path);a=p.parse_args()
    try:require(os.geteuid()==0,"root source needed");backup(a.source,Path(__file__).resolve().parent,a.gate);return 0
    except Exception:print("FINAL_DELTA_BACKUP_BLOCKED=true",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())

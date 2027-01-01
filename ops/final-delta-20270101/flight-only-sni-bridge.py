#!/usr/bin/env python3
"""Exact Flight-only old RU188 SNI bridge. BandBook and all unrelated relay map bytes retained.
No mutation without explicit fresh approval. Never starts/stops application or alters DNS.
"""
import argparse,datetime as dt,hashlib,json,os,re,stat,subprocess,tempfile,time
from pathlib import Path
HOST="flight-profile.bandbook.site"
SOURCE_IP="188.120.254.223"
TARGET_IP="62.173.154.194"
MAP=Path("/etc/nginx/streams.d/01-mtproxy-443.conf")
OLD_SHA="d983881bcfe846ac6b38ec17678d97d9a5a7c3a0f8172019b3a159784b41c457"
NEW_SHA="7e87dd573ee38cd7eb877409c1592df2d06f83e5b34345341ed6f316996230ff"
BACKUP_DIR=Path("/root/migration-flight-sni-20270101")
BACKUP=BACKUP_DIR/("01-mtproxy-443.conf.before-"+OLD_SHA)
UNITS=("flight-bot.service","flight-passenger-web.service","bandsongbook-sync.service")
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def digest(b):return hashlib.sha256(b).hexdigest()
def call(args,timeout=30):
    return subprocess.run(args,capture_output=True,text=True,check=True,timeout=timeout).stdout
def read_map():
    require(MAP.resolve(strict=True)==MAP,"unexpected map path")
    st=MAP.lstat();require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,"unsafe map permissions")
    return MAP.read_bytes(),st
def propose(raw):
    pattern=rb"(?m)^([ \t]*flight-profile\.bandbook\.site[ \t]+)127\.0\.0\.1:8444([ \t]*;[^\r\n]*)$"
    out,n=re.subn(pattern,lambda m:m.group(1)+b"62.173.154.194:443"+m.group(2),raw)
    require(n==1 and digest(raw)==OLD_SHA and digest(out)==NEW_SHA,"map checksum or exact line mismatch")
    return out
def authorize(path,action):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=4096,"invalid approval")
    g=json.loads(path.read_text())
    keys={"schema_version","source","scope","action","requested_utc","operator_approved","target_tls_verified","old_writers_stopped","original_sha256","proposed_sha256"}
    require(set(g)==keys and g["schema_version"]==1 and g["source"]=="ru188" and g["scope"]=="flight-profile-only" and g["action"]==action and all(g[x] is True for x in ("operator_approved","target_tls_verified","old_writers_stopped")) and g["original_sha256"]==OLD_SHA and g["proposed_sha256"]==NEW_SHA,"invalid scope approval")
    require(isinstance(g["requested_utc"],str) and g["requested_utc"].endswith("Z"),"UTC approval required")
    age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g["requested_utc"].replace("Z","+00:00"))).total_seconds()
    require(-30<=age<=900,"stale approval")
def host_check():
    data=json.loads(call(["/usr/sbin/ip","-j","-4","addr","show"]))
    require(SOURCE_IP in {a.get("local") for x in data for a in x.get("addr_info",[])},"wrong source host")
def old_writers_stopped():
    for u in UNITS:
        r=call(["systemctl","show",u,"-p","ActiveState","-p","MainPID"])
        d=dict(x.split("=",1) for x in r.splitlines() if "=" in x)
        require(d.get("ActiveState")=="inactive" and d.get("MainPID")=="0","old Flight writer active")
def probe(ip):
    base=["curl","--noproxy","*","--resolve",HOST+":443:"+ip,"--fail","--silent","--show-error","--connect-timeout","10","--max-time","20"]
    raw=call(base+["https://"+HOST+"/health"],timeout=25)
    require(json.loads(raw)=={"status":"ok"},"not real Flight web healthy response")
    for suffix in ("/privacy","/assets/app.js"):
        call(base+["-o","/dev/null","https://"+HOST+suffix],timeout=25)
def config_test():call(["/usr/sbin/nginx","-t"])
def reload_nginx():call(["/usr/sbin/nginx","-s","reload"])
def write_map(data,st):
    fd,tmp=tempfile.mkstemp(prefix=".flight-bridge-",dir=MAP.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode));os.fchown(f.fileno(),st.st_uid,st.st_gid)
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,MAP)
        dfd=os.open(MAP.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def backup(raw):
    BACKUP_DIR.mkdir(mode=0o700,exist_ok=True)
    st=BACKUP_DIR.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_mode&0o077==0,"unsafe backup dir")
    if BACKUP.exists():require(BACKUP.is_file() and not BACKUP.is_symlink() and digest(BACKUP.read_bytes())==OLD_SHA,"backup mismatch")
    else:
        with BACKUP.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.chmod(BACKUP,0o600)
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--mode",choices=("plan","apply","rollback"),required=True)
    p.add_argument("--approval",type=Path)
    a=p.parse_args();os.umask(0o077);require(os.geteuid()==0,"root required");host_check()
    raw,st=read_map();config_test()
    if a.mode=="plan":
        out=propose(raw)
        print(json.dumps({"mode":"plan","scope":HOST,"map":str(MAP),"original_sha256":digest(raw),"proposed_sha256":digest(out),"other_bytes_preserved":True,"mutation":False},sort_keys=True))
        return
    require(a.approval is not None,"approval required");authorize(a.approval,a.mode)
    old_writers_stopped()
    if a.mode=="apply":
        out=propose(raw)
        # Independent end-to-end TLS verification against literal target; no bypass.
        probe(TARGET_IP);backup(raw)
        require(digest(read_map()[0])==OLD_SHA,"concurrent map change")
        attempted_reload=False
        try:
            write_map(out,st);require(digest(read_map()[0])==NEW_SHA,"replacement mismatch")
            config_test();attempted_reload=True;reload_nginx()
            for attempt in range(3):
                try:
                    probe(SOURCE_IP);break
                except (RuntimeError,subprocess.SubprocessError,ValueError):
                    if attempt==2:raise
                    time.sleep(3)
        except BaseException:
            # Restore only our exact changed hash. Never overwrite concurrent edits.
            current,_=read_map()
            if digest(current)==NEW_SHA:
                write_map(raw,st);config_test()
                if attempted_reload:reload_nginx()
            raise
        print(json.dumps({"mode":"apply","scope":HOST,"new_upstream":TARGET_IP+":443","map_sha256":NEW_SHA,"old_cached_https_health":True,"other_bytes_preserved":True,"old_writers_stopped":True},sort_keys=True))
    else:
        require(digest(raw)==NEW_SHA and BACKUP.is_file() and not BACKUP.is_symlink(),"rollback gate mismatch")
        old=BACKUP.read_bytes();require(digest(old)==OLD_SHA,"rollback backup mismatch")
        require(digest(read_map()[0])==NEW_SHA,"concurrent map change")
        attempted_reload=False
        try:
            write_map(old,st);config_test();attempted_reload=True;reload_nginx()
        except BaseException:
            current,_=read_map()
            if digest(current)==OLD_SHA:
                write_map(raw,st);config_test()
                if attempted_reload:reload_nginx()
            raise
        print(json.dumps({"mode":"rollback","scope":HOST,"map_sha256":OLD_SHA,"old_writers_stopped":True,"application_restart":False},sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("FLIGHT_SNI_BRIDGE_BLOCKED")

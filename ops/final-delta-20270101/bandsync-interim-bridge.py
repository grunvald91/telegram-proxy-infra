#!/usr/bin/env python3
"""Exact two-location BandSync interim bridge. Never output opaque path or change SNI.
Plan mode read-only; apply/rollback require fresh immutable scoped approval.
"""
import argparse,datetime as dt,hashlib,json,os,re,stat,subprocess,tempfile,time
from pathlib import Path
SOURCE="188.120.254.223"; TARGET="62.173.154.194"; HOST="bandbook.site"
CONF=Path("/etc/nginx/sites-enabled/bandbook")
STREAM=Path("/etc/nginx/streams.d/01-mtproxy-443.conf")
OLD="dbb3ff0b1f07a96a14a290e23265a740584bcae51cb6f9005b72083289ff12d4"
SNI="7e87dd573ee38cd7eb877409c1592df2d06f83e5b34345341ed6f316996230ff"
BLOCKS={"sync":"4359707f4725481b2e09d943da80e9cd4fff794211ae7a0a76cc529653353ac8","audio":"ffe1b90be5aa5f3151d4c0cb2928df055a67aea75e9b23afa15b7d073865b814"}
BACKUP=Path("/root/migration-bandsync-interim-20270101")/("bandbook.before-"+OLD)
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def digest(b):return hashlib.sha256(b).hexdigest()
def call(args,timeout=60):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=timeout).stdout
def read_conf():
    require(CONF.resolve(strict=True)==CONF,"unexpected vhost path")
    st=CONF.lstat();require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,"unsafe permissions")
    return CONF.read_bytes(),st
def propose(raw):
    require(digest(raw)==OLD,"original vhost digest mismatch")
    s=raw.decode();changes=[]
    for name,sha in BLOCKS.items():
        matches=list(re.finditer(r"(?m)^\s*location\s+/"+name+r"/\s*\{",s))
        require(len(matches)==1,"exact one location required")
        m=matches[0];start=s.index("{",m.start());depth=1;j=start+1
        while j<len(s) and depth:
            if s[j]=="{":depth+=1
            elif s[j]=="}":depth-=1
            j+=1
        require(depth==0,"unbalanced location")
        b=s[m.start():j];require(digest(b.encode())==sha,"exact location digest mismatch")
        upstream="proxy_pass http://127.0.0.1:8787;"
        require(b.count(upstream)==1 and b.count("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")==1,"unexpected source directives")
        indent=re.search(r"(?m)^([ \t]*)proxy_pass ",b).group(1)
        replacement="\n".join([upstream.replace("http://127.0.0.1:8787","https://62.173.154.194:9443")]+[indent+x for x in (
          "proxy_ssl_server_name on;","proxy_ssl_name bandbook.site;","proxy_ssl_verify on;",
          "proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;",
          "proxy_ssl_verify_depth 3;","proxy_ssl_session_reuse off;")])
        new=b.replace(upstream,replacement).replace("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;","proxy_set_header X-Forwarded-For $remote_addr;")
        changes.append((m.start(),j,new))
    out=s
    for start,end,new in sorted(changes,reverse=True):out=out[:start]+new+out[end:]
    return out.encode()
def host_check():
    data=json.loads(call(["/usr/sbin/ip","-j","-4","addr","show"]))
    require(SOURCE in {a.get("local") for x in data for a in x.get("addr_info",[])},"wrong source")
    require(digest(STREAM.read_bytes())==SNI,"stream config drift")
def stopped():
    r=call(["systemctl","show","bandsongbook-sync.service","-p","ActiveState","-p","MainPID"])
    d=dict(x.split("=",1) for x in r.splitlines() if "=" in x)
    require(d.get("ActiveState")=="inactive" and d.get("MainPID")=="0","old BandSync writer active")
def probe(ip,port):
    for host in (HOST,"www."+HOST):
        for endpoint in ("/sync/pull","/audio/exists"):
            cmd=["curl","--noproxy","*","--resolve",f"{host}:{port}:{ip}","--silent","--show-error","--connect-timeout","10","--max-time","20","-H","Content-Type: application/json","-X","POST","--data","{}","-w","\n%{http_code}",f"https://{host}:{port}{endpoint}"]
            body,code=call(cmd,25).rsplit("\n",1);require(code=="422" and isinstance(json.loads(body).get("detail"),list),"not expected safe validation response")
def config_test():call(["/usr/sbin/nginx","-t"])
def reload_nginx():call(["/usr/sbin/nginx","-s","reload"])
def write_conf(data,st):
    fd,tmp=tempfile.mkstemp(prefix=".bandsync-interim-",dir=CONF.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode));os.fchown(f.fileno(),st.st_uid,st.st_gid);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,CONF)
        dfd=os.open(CONF.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def backup(raw):
    BACKUP.parent.mkdir(mode=0o700,exist_ok=True)
    st=BACKUP.parent.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_mode&0o077==0,"unsafe backup")
    if BACKUP.exists():require(BACKUP.is_file() and not BACKUP.is_symlink() and digest(BACKUP.read_bytes())==OLD,"backup mismatch")
    else:
        with BACKUP.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.chmod(BACKUP,0o600)
def authorize(path,action):
    require(path and path.is_file() and not path.is_symlink() and path.stat().st_size<=4096,"approval required")
    g=json.loads(path.read_text())
    keys={"schema_version","source","scope","action","requested_utc","operator_approved","target_tls_verified","old_writer_stopped","original_sha256","proposed_sha256"}
    require(set(g)==keys and g["schema_version"]==1 and g["source"]=="ru188" and g["scope"]=="bandsync-two-locations-only" and g["action"]==action and all(g[x] is True for x in ("operator_approved","target_tls_verified","old_writer_stopped")) and g["original_sha256"]==OLD,"invalid approval")
    require(re.fullmatch("[a-f0-9]{64}",g["proposed_sha256"]) is not None and g["requested_utc"].endswith("Z"),"invalid scope proof")
    age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g["requested_utc"].replace("Z","+00:00"))).total_seconds()
    require(-30<=age<=900,"stale approval");return g["proposed_sha256"]
def main():
    p=argparse.ArgumentParser();p.add_argument("--mode",choices=("plan","probe-target","apply","rollback"),required=True);p.add_argument("--approval",type=Path)
    a=p.parse_args();os.umask(0o077);require(os.geteuid()==0,"root required");host_check();raw,st=read_conf();stopped();config_test()
    if a.mode=="plan":
        out=propose(raw);print(json.dumps({"mode":"plan","original_sha256":digest(raw),"proposed_sha256":digest(out),"scope":["/sync/","/audio/"],"other_bytes_preserved":True,"mutation":False}));return
    if a.mode=="probe-target":
        require(digest(raw)==OLD,"source changed");probe(TARGET,9443);print("TARGET_SOURCE_ONLY_TLS_BANDSYNC_VALIDATION_PASS");return
    newsha=authorize(a.approval,a.mode)
    if a.mode=="apply":
        out=propose(raw);require(digest(out)==newsha,"unapproved proposed hash");probe(TARGET,9443);backup(raw)
        require(digest(read_conf()[0])==OLD,"concurrent vhost change")
        attempt=False
        try:
            write_conf(out,st);require(digest(read_conf()[0])==newsha,"replacement mismatch");config_test();attempt=True;reload_nginx()
            for i in range(3):
                try:probe(SOURCE,443);break
                except (RuntimeError,subprocess.SubprocessError,ValueError):
                    if i==2:raise
                    time.sleep(3)
            require(digest(STREAM.read_bytes())==SNI,"stream changed")
        except BaseException:
            if digest(read_conf()[0])==newsha:
                write_conf(raw,st);config_test()
                if attempt:reload_nginx()
            raise
        print(json.dumps({"mode":"apply","scope":["/sync/","/audio/"],"new_sha256":newsha,"old_cached_tls_validation":True,"stream_unchanged":True}))
    else:
        require(digest(raw)==newsha and BACKUP.is_file() and not BACKUP.is_symlink(),"rollback gate mismatch")
        old=BACKUP.read_bytes();require(digest(old)==OLD and digest(propose(old))==newsha,"backup mismatch")
        require(digest(read_conf()[0])==newsha,"concurrent conf change")
        attempt=False
        try:write_conf(old,st);config_test();attempt=True;reload_nginx()
        except BaseException:
            if digest(read_conf()[0])==OLD:
                write_conf(raw,st);config_test()
                if attempt:reload_nginx()
            raise
        print("BANDSYNC_INTERIM_ROLLBACK_PASS")
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("BANDSYNC_INTERIM_BRIDGE_BLOCKED")

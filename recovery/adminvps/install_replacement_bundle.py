#!/usr/bin/env python3
"""Unified fail-closed installer for reviewed source-only replacement bundles.

Default plan/check is offline. Install requires explicit new-host gate, actual
new host address/SSH fingerprint, independently pinned manifest and exact
source inventory. Never enable/start services or overwrite existing files.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,shutil,stat,subprocess,sys,tempfile
from pathlib import Path,PurePosixPath
from clean_stage import validate_target,PROTECTED,no_duplicates
from fi_public_enrollment_stage import protected_read
import replacement_dns_bundle as dns_runtime
import replacement_dns_catalog as dns_catalog
import replacement_telemt_bundle as telemt
import replacement_xray_bundle as xray
import replacement_private_snapshot_bundle as snapshot
import replacement_public_ingress_bundle as ingress
import replacement_private_forwarding_bundle as forwarding
KIND={"dns-runtime","dns-candidate","telemt-runtime","xray-runtime","snapshot-runtime","ingress-runtime","forwarding-runtime"}
PLAN_KIND={"ingress-plan","forwarding-client-plan","forwarding-server-plan"}
SHA=re.compile(r"[a-f0-9]{64}\Z")
def require(ok,msg):
    if not ok:raise ValueError(msg)
def digest(raw):return hashlib.sha256(raw).hexdigest()
def safe_path(name):
    require(isinstance(name,str) and re.fullmatch(r"[a-zA-Z0-9._/-]{1,240}",name) and not PurePosixPath(name).is_absolute() and all(x not in (".","..") for x in PurePosixPath(name).parts),"Unsafe bundle path")
    return PurePosixPath(name)
def read_owned(path,maximum,owner_uid,*,private=True):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_uid==owner_uid and not st.st_mode&(0o077 if private else 0o022) and st.st_nlink==1 and 1<=st.st_size<=maximum,"Unsafe source or destination file")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(maximum+1)
        require(len(raw)==st.st_size,"File modified during read")
        return raw
    finally:os.close(fd)
def validate_install_target(t):
    if type(t) is dict and t.get("role")=="controller":
        import ipaddress
        require(set(t)=={"schema_version","role","country","node_id","ssh_ipv4","stage_hostname","host_key_fingerprint","approved_for_staging","subscriber_publication_allowed"} and
            type(t["schema_version"]) is int and t["schema_version"]==1 and t["country"] in ("ru","by") and isinstance(t["node_id"],str) and
            re.fullmatch(r"rebuild-(ru|by)-[a-z0-9]{4,16}",t["node_id"]) and t["node_id"].split("-")[1]==t["country"] and
            t["stage_hostname"]==t["node_id"]+".mnebyvpn.site" and isinstance(t["host_key_fingerprint"],str) and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",t["host_key_fingerprint"]) and
            t["approved_for_staging"] is True and t["subscriber_publication_allowed"] is False,"Unreviewed controller target")
        ip=ipaddress.IPv4Address(t["ssh_ipv4"]);require(str(ip)==t["ssh_ipv4"] and ip.is_global and t["ssh_ipv4"] not in PROTECTED,"Existing/protected controller address forbidden")
        return t
    return validate_target(t)
def inventory(kind,target):
    node=target["node_id"]
    if kind=="dns-runtime":
        return {"runtime/"+x for x in dns_runtime.FILES}|{"units/"+x for x in dns_runtime.unit_sources(target)}
    if kind=="dns-candidate":return {"review.json","catalog.json","Corefile","nginx.conf"}
    if kind=="telemt-runtime":
        return {"runtime/"+x for x in telemt.FILES}|{"units/mneby-replacement-telemt-"+node+".service"}
    if kind=="xray-runtime":
        return {"runtime/"+x for x in xray.FILES}|{"units/mneby-replacement-xray-"+node+".service"}
    if kind=="snapshot-runtime":return set(snapshot.FILES)
    if kind=="ingress-runtime":return {"runtime/"+x for x in ingress.FILES}
    if kind=="forwarding-runtime":return {"runtime/"+x for x in forwarding.FILES}
    raise ValueError("Unexpected runtime kind")
def verify_bundle(kind,target,bundle,expected,*,owner_uid=0):
    validate_install_target(target);require(kind in KIND and (target.get("role")!="controller" or kind=="forwarding-runtime"),"Bundle cannot install on this role")
    require(isinstance(expected,str) and SHA.fullmatch(expected),"Independent manifest SHA required")
    st=bundle.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==owner_uid and not st.st_mode&0o077,"Unprotected bundle directory")
    raw=read_owned(bundle/"manifest.json",100000,owner_uid);require(digest(raw)==expected,"Bundle manifest differs from reviewed pin")
    m=json.loads(raw,object_pairs_hook=no_duplicates);require(type(m) is dict and type(m.get("files")) is dict,"Invalid bundle manifest")
    if kind=="dns-candidate":
        require(m.get("node_id")==target["node_id"] and m.get("private_candidate_only") is True and m.get("public_activation") is False and m.get("customer_publication") is False,"Unsafe DNS candidate")
    elif kind=="forwarding-runtime":
        require(m.get("schemaVersion")==1 and m.get("installed") is False and m.get("started") is False,"Unsafe forwarding source bundle")
    elif kind=="ingress-runtime":
        require(m.get("schemaVersion")==1 and m.get("nodeId")==target["node_id"] and m.get("installed") is False and m.get("started") is False,"Unsafe ingress source bundle")
    else:
        require(m.get("schemaVersion")==1 and m.get("nodeId")==target["node_id"] and m.get("privateOnly") is True and m.get("publicActivation") is False,"Unsafe private runtime bundle")
    names=inventory(kind,target);require(set(m["files"])==names,"Bundle source inventory differs")
    actual=set();data={}
    for p in bundle.rglob("*"):
        require(not p.is_symlink(),"Bundle contains symlink")
        if p.is_dir():
            meta=p.lstat();require(meta.st_uid==owner_uid and not meta.st_mode&0o022,"Writable bundle subdirectory");continue
        actual.add(p.relative_to(bundle).as_posix())
    require(actual==names|{"manifest.json"},"Bundle contains unexpected file")
    for name in sorted(names):
        safe_path(name);h=m["files"][name];require(isinstance(h,str) and SHA.fullmatch(h),"Invalid source digest")
        body=read_owned(bundle/name,1000000,owner_uid);require(digest(body)==h,"Bundle file integrity failed")
        data[name]=body
    if kind=="dns-candidate":
        review=json.loads(data["review.json"],object_pairs_hook=no_duplicates);catalog=json.loads(data["catalog.json"],object_pairs_hook=no_duplicates)
        rendered,_=dns_catalog.render(target,review,catalog)
        require(rendered==data|{"manifest.json":raw},"DNS candidate is not exact reviewed catalog rendering")
    return data|{"manifest.json":raw}
def operations(kind,target,data):
    node=target["node_id"];app=Path("/opt/mnebyvpn-nodekit");state=Path("/var/lib/mnebyvpn-nodekit")/node
    out={}
    for name,raw in data.items():
        safe_path(name)
        if kind=="dns-candidate":
            destination=state/"dns-candidate"/name;mode=0o600
        elif name=="manifest.json":
            base={"dns-runtime":app/"replacement-dns","telemt-runtime":app/"replacement-telemt"/node,"xray-runtime":app/"replacement-xray"/node,
                "snapshot-runtime":app/"replacement-snapshot-delivery","ingress-runtime":app/"replacement-ingress"/node,"forwarding-runtime":app/"replacement-private-forwarding"}[kind]
            destination=base/"installed-source-manifest.json";mode=0o600
        elif name.startswith("units/"):
            destination=Path("/etc/systemd/system")/name.split("/",1)[1];mode=0o644
        elif kind=="dns-runtime":
            destination=app/"replacement-dns"/name.removeprefix("runtime/");mode=0o644
        elif kind in ("telemt-runtime","xray-runtime","ingress-runtime"):
            destination=app/{"telemt-runtime":"replacement-telemt","xray-runtime":"replacement-xray","ingress-runtime":"replacement-ingress"}[kind]/node/name.removeprefix("runtime/");mode=0o644
        elif kind=="snapshot-runtime":
            destination=app/"replacement-snapshot-delivery"/name;mode=0o644
        elif kind=="forwarding-runtime":
            destination=app/"replacement-private-forwarding"/name.removeprefix("runtime/");mode=0o644
        else:raise ValueError("Unexpected destination")
        require(destination not in out,"Duplicate destination")
        out[destination]=(raw,mode)
    return out
def check_dir(path,owner_uid,*,private=False):
    s=path.lstat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==owner_uid and not s.st_mode&(0o077 if private else 0o022),"Unsafe install directory")
def actual_path(root,absolute):return root/str(absolute).lstrip("/")
def ancestors(root,path):
    current=path.parent;items=[]
    while current!=root:
        require(root in current.parents,"Destination escapes root");items.append(current);current=current.parent
    return [root,*reversed(items)]
def preflight_paths(root,ops,owner_uid,*,check_only=False):
    for path,(raw,mode) in ops.items():
        dst=actual_path(root,path)
        for directory in ancestors(root,dst):
            if directory.exists() or directory.is_symlink():check_dir(directory,owner_uid,private=False)
            elif check_only:raise ValueError("Installed bundle directory missing")
        if dst.exists() or dst.is_symlink():
            require(read_owned(dst,max(10000,len(raw)),owner_uid,private=mode==0o600)==raw and stat.S_IMODE(dst.stat().st_mode)==mode,"Existing differing file; refuse overwrite")
        elif check_only:raise ValueError("Installed bundle file missing")
def apply(root,ops,*,owner_uid=0,install=False,after_write=lambda p:None):
    """Transactional best effort rollback of *only* newly created files and
    empty directories. An existing differing file is never overwritten."""
    require(root.is_absolute() and root.is_dir() and not root.is_symlink(),"Invalid installation root")
    preflight_paths(root,ops,owner_uid,check_only=not install)
    if not install:return {"checked":True,"createdFiles":0,"started":False}
    created=[];dirs=[]
    try:
        for p,(raw,mode) in ops.items():
            dst=actual_path(root,p)
            for directory in ancestors(root,dst):
                if not directory.exists() and not directory.is_symlink():
                    # The node data hierarchy is private; source code and
                    # systemd unit directories contain no secrets.
                    suffix=directory.relative_to(root).parts
                    private=suffix[:3]==("var","lib","mnebyvpn-nodekit")
                    directory.mkdir(mode=0o700 if private else 0o755);dirs.append(directory)
                check_dir(directory,owner_uid,private=False)
            if dst.exists() or dst.is_symlink():
                require(read_owned(dst,max(10000,len(raw)),owner_uid,private=mode==0o600)==raw and stat.S_IMODE(dst.stat().st_mode)==mode,"Install race/different file")
                continue
            fd,tmp=tempfile.mkstemp(prefix=".replacement-install-",dir=dst.parent)
            try:
                os.fchmod(fd,mode)
                with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
                os.link(tmp,dst,follow_symlinks=False);created.append((dst,digest(raw),len(raw)))
                dirfd=os.open(dst.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:os.fsync(dirfd)
                finally:os.close(dirfd)
            finally:Path(tmp).unlink(missing_ok=True)
            after_write(dst)
        preflight_paths(root,ops,owner_uid,check_only=True)
        return {"checked":True,"createdFiles":len(created),"started":False}
    except Exception:
        rollback_ok=True
        for dst,expected,size in reversed(created):
            try:
                require(digest(read_owned(dst,max(1000000,size),owner_uid,private=False))==expected,"Created file changed during rollback")
                dst.unlink()
            except Exception:rollback_ok=False
        for d in reversed(dirs):
            try:d.rmdir()
            except OSError:pass
        if not rollback_ok:raise RuntimeError("Rollback incomplete; operator review required")
        raise
def host_preflight(target,*,runner=subprocess.run):
    validate_install_target(target)
    result=runner(["/usr/sbin/ip","-j","-4","addr","show"],check=True,capture_output=True,text=True,timeout=8)
    ips={x.get("local") for iface in json.loads(result.stdout) for x in iface.get("addr_info",[])}
    require(target["ssh_ipv4"] in ips and not ips&PROTECTED,"Not the independently reviewed fresh host")
    pub=runner(["/usr/bin/ssh-keygen","-lf","/etc/ssh/ssh_host_ed25519_key.pub","-E","sha256"],check=True,capture_output=True,text=True,timeout=5).stdout.split()
    require(len(pub)>=2 and pub[1]==target["host_key_fingerprint"],"Host key fingerprint mismatch")
    return True
def colocation_preflight(target,*,runner=subprocess.run,cgroup=lambda pid:Path("/proc",str(pid),"cgroup").read_text(),meminfo=lambda:Path("/proc/meminfo").read_text(),disk=shutil.disk_usage):
    """Read-only checks on a separately reviewed new target. Reject port
    conflicts, public billing stores and old services; report actual resources."""
    validate_install_target(target);node=target["node_id"]
    rows=runner(["/usr/bin/ss","-H","-lntup"],check=True,capture_output=True,text=True,timeout=8).stdout.splitlines()
    private={18854:"mneby-replacement-dns-"+node+".service",18855:"mneby-replacement-dns-"+node+"-origin.service",
        18946:"mneby-replacement-xray-"+node+".service",2054:"mneby-replacement-xray-"+node+".service",
        9096:"mneby-replacement-telemt-"+node+".service",9447:"mneby-replacement-telemt-"+node+".service"}
    public={443:"mneby-replacement-ingress-"+node+"-sni.service",853:"mneby-replacement-ingress-"+node+"-front.service",
        8443:"mneby-replacement-ingress-"+node+"-front.service",2053:"mneby-replacement-ingress-"+node+"-front.service",9446:"mneby-replacement-ingress-"+node+"-front.service"}
    def owner(row,unit):
        pids=re.findall(r"pid=(\d+)",row)
        return bool(pids) and all(unit in cgroup(pid) for pid in pids)
    checked=0
    for row in rows:
        cols=row.split();require(len(cols)>=6,"Unexpected socket inventory")
        proto=cols[0];address,sep,port=cols[4].rpartition(":")
        if not sep or not port.isdigit():continue
        port=int(port)
        if target.get("role")=="controller":
            if proto=="tcp" and port in (5432,6379,27017):
                require(address in ("127.0.0.1","[::1]","::1"),"Public DB/cache listener on controller")
            if proto=="tcp" and 19096<=port<=19159:
                require(address=="127.0.0.1" and bool(re.search(r"pid=\d+",row)) and all("mneby-replacement-forward-dns-meter-" in cgroup(pid) and "-bridge.service" in cgroup(pid) for pid in re.findall(r"pid=(\d+)",row)),"Meter bridge port conflict")
                checked+=1
        elif proto=="tcp" and port in private:
            require(address=="127.0.0.1" and owner(row,private[port]),"Private service port occupied by another process")
            checked+=1
        elif proto=="tcp" and port in public:
            require(address==target["ssh_ipv4"] and owner(row,public[port]),"Public ingress port occupied by another process")
            checked+=1
        elif proto=="udp" and port==51821:
            unit="mnebyvpn-replacement-awg@"+node+".service"
            require(owner(row,unit),"AWG port occupied by another process")
            checked+=1
    mem=re.search(r"^MemTotal:\s+(\d+) kB",meminfo(),re.M);require(mem,"Memory inventory unavailable")
    memory_mib=int(mem.group(1))//1024;free_gib=disk("/").free//(1024**3)
    require(free_gib>=2,"Insufficient free disk for safe staging")
    return {"checkedListeners":checked,"memoryMiB":memory_mib,"freeDiskGiB":free_gib,"resourceWarning":memory_mib<(2048 if target.get("role")=="controller" else 1024),"productionLoadTested":False}
def verified_plan(target,kind,bundle,expected_manifest,*,expected_review,review,controller,trust=None,catalog=None,descriptor=None,owner_uid=0):
    """Signed plan, separately verified against exact regenerated outputs."""
    validate_install_target(target);require(kind in PLAN_KIND,"Wrong plan kind")
    now=time_now()
    if kind=="ingress-plan":
        require(target.get("role")!="controller" and trust is not None and catalog is not None,"Foreign ingress plan required")
        from replacement_public_ingress import verify_release,render,unit_sources
        r=verify_release(target,trust,review,controller,expected_review,now)
        expected=render(target,r,catalog)|{"units/"+k:v.encode("ascii") for k,v in unit_sources(target,r).items()}
    else:
        from replacement_private_forwarding import verify_review,server_plan
        r=verify_review(review,descriptor,controller,expected_review,now)
        srv=server_plan(r);expected={"server/authorized_keys":srv["authorized_keys"].encode("ascii"),"server/sshd_config":srv["sshd_config"].encode("ascii")}|{"units/"+k:v.encode("ascii") for k,v in forwarding.units(r).items()}
        is_controller=target.get("role")=="controller"
        if kind=="forwarding-server-plan":
            require(target["stage_hostname"]==r["sshHost"] and target["ssh_ipv4"]==r["sshIpv4"] and is_controller==(r["kind"]=="dns-meter"),"Wrong reviewed forwarding server")
            import base64
            fp=base64.b64decode(target["host_key_fingerprint"].split(":")[1]+"=").hex()
            require(fp==r["sshHostKeySha256"],"Forwarding host fingerprint differs")
        else:
            require(is_controller==(r["kind"]=="telemt-admin") and (is_controller or target["node_id"]==r["nodeId"]),"Wrong reviewed forwarding client")
    st=bundle.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==owner_uid and not st.st_mode&0o077,"Unprotected signed plan bundle")
    raw=read_owned(bundle/"manifest.json",100000,owner_uid);require(digest(raw)==expected_manifest,"Plan manifest pin differs")
    m=json.loads(raw,object_pairs_hook=no_duplicates);require(m.get("installed") is False and m.get("started") is False and m.get("files")=={k:digest(v) for k,v in expected.items()},"Plan differs from signed renderer")
    actual=set()
    for p in bundle.rglob("*"):
        require(not p.is_symlink(),"Plan contains symlink")
        if p.is_dir():check_dir(p,owner_uid);continue
        actual.add(p.relative_to(bundle).as_posix())
    require(actual==set(expected)|{"manifest.json"},"Unexpected plan file")
    for name,body in expected.items():
        safe_path(name);require(read_owned(bundle/name,1000000,owner_uid)==body,"Signed plan file altered")
    node=target["node_id"];state=Path("/var/lib/mnebyvpn-nodekit")/node;app=Path("/opt/mnebyvpn-nodekit")
    ops={}
    if kind=="ingress-plan":
        ops[state/"public-ingress/front.conf"]=(expected["front.conf"],0o600)
        ops[app/"replacement-ingress"/node/"sni.conf"]=(expected["sni.conf"],0o644)
        for name,body in expected.items():
            if name.startswith("units/"):ops[Path("/etc/systemd/system")/name.split("/",1)[1]]=(body,0o644)
    else:
        # Server SSH config is deliberately staged, not installed into sshd.
        # Dedicated account, effective sshd validation and separate reload gate
        # are not part of this file installer.
        if kind=="forwarding-server-plan":
            for name,body in expected.items():
                if name.startswith("server/"):ops[state/"forwarding-plans"/r["kind"]/r["nodeId"]/name.split("/",1)[1]]=(body,0o600)
                if r["kind"]=="dns-meter" and name.endswith("-bridge.service"):ops[Path("/etc/systemd/system")/name.split("/",1)[1]]=(body,0o644)
        else:
            for name,body in expected.items():
                if name.startswith("units/") and not name.endswith("-bridge.service"):ops[Path("/etc/systemd/system")/name.split("/",1)[1]]=(body,0o644)
    require(ops,"No reviewed plan operations");return ops
def time_now():
    import time
    return time.time()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--kind",required=True,choices=sorted(KIND|PLAN_KIND));p.add_argument("--mode",choices=("plan","check","install"),default="plan")
    p.add_argument("--target",required=True,type=Path);p.add_argument("--bundle",required=True,type=Path);p.add_argument("--manifest-sha256",required=True)
    for k in ("review","controller","trust","catalog","descriptor"):p.add_argument("--"+k,type=Path)
    p.add_argument("--expected-review-sha256");p.add_argument("--telemt-binary-sha256");a=p.parse_args()
    try:
        target=validate_install_target(json.loads(protected_read(a.target,4096),object_pairs_hook=no_duplicates))
        if a.kind in PLAN_KIND:
            require(a.review and a.controller and a.expected_review_sha256,"Signed plan review required")
            rd=lambda p,limit=10000:json.loads(protected_read(p,limit),object_pairs_hook=no_duplicates) if p else None
            ops=verified_plan(target,a.kind,a.bundle,a.manifest_sha256,expected_review=a.expected_review_sha256,review=rd(a.review),controller=a.controller,
                trust=rd(a.trust),catalog=rd(a.catalog,700000),descriptor=rd(a.descriptor))
        else:
            data=verify_bundle(a.kind,target,a.bundle,a.manifest_sha256);ops=operations(a.kind,target,data)
        if a.mode=="plan":result={"nodeId":target["node_id"],"kind":a.kind,"files":len(ops),"installed":False,"started":False}
        else:
            require(os.geteuid()==0,"Root new-host install required");host_preflight(target);resources=colocation_preflight(target)
            if a.kind=="telemt-runtime":
                from replacement_telemt_smoke import validate_stage
                require(isinstance(a.telemt_binary_sha256,str) and SHA.fullmatch(a.telemt_binary_sha256),"Independent Telemt binary pin required")
                binary=validate_stage(target,a.telemt_binary_sha256,subprocess.run)
                ops[Path("/opt/mnebyvpn-nodekit/replacement-telemt")/target["node_id"]/"telemt"]=(binary,0o555)
            if a.mode=="install":require(os.environ.get("MNEBYVPN_REPLACEMENT_BUNDLE_INSTALL")=="enabled","Explicit new-host install gate")
            result=apply(Path("/"),ops,install=a.mode=="install")|{"nodeId":target["node_id"],"kind":a.kind,"colocation":resources}
        print(json.dumps(result,sort_keys=True));return 0
    except Exception:print("REPLACEMENT_BUNDLE_INSTALL_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

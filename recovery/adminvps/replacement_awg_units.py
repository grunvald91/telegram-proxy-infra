#!/usr/bin/env python3
"""Exact inactive replacement-only systemd templates and guarded AWG lifecycle.

The installer never enables or starts a unit. Runtime up requires a separately
signed active manifest and an absent interface; teardown does not require the
controller to remain online, and never executes changed config hooks.
"""
from __future__ import annotations
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from clean_stage import STATE_ROOT, no_duplicates
from fi_public_enrollment_stage import protected_dir, protected_read
from replacement_awg_policy import NODE
from replacement_awg_service import units as service_units, active
import replacement_awg_runtime as runtime
import replacement_awg_guard as guard

APP="/opt/mnebyvpn-nodekit/replacement-runtime"
SYSTEMD=Path("/etc/systemd/system")
RUN=Path("/run")
PREFIX="mnebyvpn-replacement-awg"
class LifecycleError(ValueError):pass

def require(ok,reason):
    if not ok:raise LifecycleError(reason)

def units(node_id):
    return (*service_units(node_id),PREFIX+"-egress@"+node_id+".service")

def unit_sources():
    python="/usr/bin/python3 "+APP+"/"
    runtime_check=python+"replacement_awg_runtime.py --node-id %i"
    lifecycle=python+"replacement_awg_units.py --node-id %i"
    service=python+"replacement_awg_service.py --node-id %i"
    egress=python+"replacement_awg_egress.py --node-id %i"
    restrictions="""NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
UMask=0077
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
Environment=PATH=/opt/mnebyvpn-amneziawg:/usr/sbin:/usr/bin:/sbin:/bin
Environment=WG_QUICK_USERSPACE_IMPLEMENTATION=/opt/mnebyvpn-amneziawg/amneziawg-go
Restart=no
"""
    install="\n[Install]\nWantedBy=multi-user.target\n"
    return {
        PREFIX+"@.service":f"""[Unit]
Description=MNEBYVPN replacement signed AWG %i
After=network-online.target
Wants=network-online.target
PartOf={PREFIX}-watchdog@%i.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=45
TimeoutStopSec=45
{restrictions}ExecStartPre={runtime_check}
ExecStart={lifecycle} --mode up
ExecStop={lifecycle} --mode down
ExecStopPost=-{lifecycle} --mode down
KillMode=control-group
"""+install,
        PREFIX+"-watchdog@.service":f"""[Unit]
Description=MNEBYVPN replacement signed lease expiry watchdog %i
Requires={PREFIX}@%i.service
BindsTo={PREFIX}@%i.service
After={PREFIX}@%i.service

[Service]
Type=simple
TimeoutStartSec=30
TimeoutStopSec=45
{restrictions}ExecStartPre={runtime_check}
ExecStart={service} --mode watchdog
ExecStopPost=-{lifecycle} --mode down
ExecStopPost=-/usr/bin/systemctl --no-block stop {PREFIX}@%i.service
KillMode=control-group
"""+install,
        PREFIX+"-egress@.service":f"""[Unit]
Description=MNEBYVPN replacement signed scoped egress %i
Requires={PREFIX}-watchdog@%i.service
BindsTo={PREFIX}-watchdog@%i.service
After={PREFIX}-watchdog@%i.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=45
TimeoutStopSec=45
{restrictions}ExecStartPre={egress} --mode validate
ExecStart={egress} --mode up
ExecStop={egress} --mode down
ExecStopPost=-{egress} --mode down
"""+install,
    }

def write_unit(path,payload,*,install):
    if path.exists() or path.is_symlink():
        meta=path.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022 and
                meta.st_nlink==1 and path.read_bytes()==payload,"Existing replacement unit changed")
        return
    require(install,"Missing reviewed replacement systemd template")
    fd,temp=tempfile.mkstemp(prefix=".replacement-unit-",dir=path.parent)
    try:
        os.fchmod(fd,0o644)
        with os.fdopen(fd,"wb") as stream:
            stream.write(payload);stream.flush();os.fsync(stream.fileno())
        os.link(temp,path,follow_symlinks=False)
    finally:
        Path(temp).unlink(missing_ok=True)

def install_units(node_id,*,unit_dir=SYSTEMD,install,runner=subprocess.run):
    protected_dir(unit_dir,private=False)
    for unit in units(node_id):
        for state in ("is-active","is-enabled"):
            require(runner(["systemctl",state,"--quiet",unit],check=False,capture_output=True,
                           timeout=12).returncode!=0,"Cannot install/update a live replacement unit")
    for filename,content in unit_sources().items():
        write_unit(unit_dir/filename,content.encode("ascii"),install=install)
    if install:
        runner(["systemctl","daemon-reload"],check=True,capture_output=True,timeout=15)
    return {"installed":True,"started":False,"enabled":False}

def interface_present(runner):
    result=runner(["ip","-j","link","show"],capture_output=True,text=True,check=True,timeout=8)
    data=json.loads(result.stdout)
    require(type(data) is list,"Invalid interface inventory")
    return any(row.get("ifname")=="awg0" for row in data)

def marker_path(node,run):
    require(NODE.fullmatch(node.name),"Invalid replacement marker")
    return run/(PREFIX+"-"+node.name+"-owner.json")

@contextlib.contextmanager
def lock(node,run):
    path=marker_path(node,run).with_suffix(".lock")
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o077 and info.st_nlink==1,
                "Unsafe AWG lifecycle lock")
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)

def state(node,path):
    if not path.exists() and not path.is_symlink():return None
    raw=json.loads(protected_read(path,4096),object_pairs_hook=no_duplicates)
    require(type(raw) is dict and set(raw)=={"node_id","config_sha256","binary_hashes","attempted"} and
            raw["node_id"]==node.name and type(raw["attempted"]) is bool and
            isinstance(raw["config_sha256"],str) and runtime.policy.SHA.fullmatch(raw["config_sha256"]) and
            type(raw["binary_hashes"]) is dict and set(raw["binary_hashes"])==runtime.policy.BINARIES and
            all(isinstance(h,str) and runtime.policy.SHA.fullmatch(h) for h in raw["binary_hashes"].values()),
            "Unsafe replacement interface owner marker")
    return raw

def save(path,value,*,replace=False):
    fd,temp=tempfile.mkstemp(prefix=".replacement-owner-",dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"w") as out:
            json.dump(value,out,sort_keys=True);out.flush();os.fsync(out.fileno())
        if replace:
            require(path.is_file() and not path.is_symlink(),"Owner marker disappeared")
            os.replace(temp,path)
        else:
            os.link(temp,path,follow_symlinks=False)
    finally:
        Path(temp).unlink(missing_ok=True)

def _down(node,path,runner):
    owner=state(node,path)
    present=interface_present(runner)
    if present:
        # No deletion of unknown interfaces. A valid marker proves the reviewed
        # lifecycle attempted to create awg0 on a previously empty host.
        require(owner is not None and owner["attempted"],"Unowned AWG interface; guard retained")
        config=node/"amneziawg/awg0.conf"
        try:
            raw=protected_read(config,100000)
            require(hashlib.sha256(raw).hexdigest()==owner["config_sha256"],"Teardown config changed")
            runtime.validate_config(raw)
            runtime.verify_binaries(owner["binary_hashes"],runtime.BIN)
            runner([str(runtime.BIN/"awg-quick"),"down",str(config)],check=False,
                   capture_output=True,text=True,timeout=30)
        except (OSError,ValueError,TypeError,subprocess.SubprocessError):
            # Never execute a changed config or binary on teardown.
            pass
        if interface_present(runner):
            runner(["ip","link","delete","dev","awg0"],check=False,
                   capture_output=True,text=True,timeout=10)
        require(not interface_present(runner),"AWG interface survived teardown; guard retained")
    guard.remove(node,runner=runner)
    if owner is not None:path.unlink()
    return {"interface_active":False,"published":False}

def down(node,*,run=RUN,runner=subprocess.run):
    with lock(node,run):
        return _down(node,marker_path(node,run),runner)

def up(node,*,run=RUN,runner=subprocess.run):
    approval=runtime.validate(node,runner=runner)
    with lock(node,run):
        path=marker_path(node,run)
        require(not path.exists() and not path.is_symlink() and not interface_present(runner),
                "Existing interface or marker; review required")
        for unit in ("mnebyvpn-nodekit-awg@"+node.name+".service",
                     "mnebyvpn-nodekit-awg-watchdog@"+node.name+".service",
                     "mnebyvpn-nodekit-awg-egress@"+node.name+".service"):
            require(not active(unit,runner=runner),"Legacy service running on replacement")
        owner={"node_id":node.name,"config_sha256":approval["approved_config_sha256"],
               "binary_hashes":approval["approved_binary_hashes"],"attempted":False}
        save(path,owner)
        try:
            guard.install(node,runner=runner)
            require(not interface_present(runner),"Interface appeared before managed creation")
            require(runtime.validate(node,runner=runner)==approval,"Signed runtime changed during guarded startup")
            owner["attempted"]=True;save(path,owner,replace=True)
            runner([str(runtime.BIN/"awg-quick"),"up",str(node/"amneziawg/awg0.conf")],
                   check=True,capture_output=True,text=True,timeout=35)
            require(interface_present(runner),"AWG interface not present after startup")
            guard.verify(node,runner=runner)
            runtime.validate(node,runner=runner)
        except BaseException:
            _down(node,path,runner)
            raise
    return {"interface_active":True,"published":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    p.add_argument("--mode",required=True,choices=("up","down"))
    a=p.parse_args()
    try:
        require(os.geteuid()==0 and NODE.fullmatch(a.node_id),"Root replacement identity required")
        node=STATE_ROOT/a.node_id
        result=up(node) if a.mode=="up" else down(node)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,TypeError,ValueError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_LIFECYCLE_BLOCKED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

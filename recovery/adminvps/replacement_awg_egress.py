#!/usr/bin/env python3
"""Replacement-only AWG egress with scoped ownership and fail-closed cleanup.

No arbitrary pool/interface arguments: the signed local runtime is authoritative.
The separate unit may start only when the replacement AWG and expiry watchdog
both report active. Cleanup works even when the runtime admission is corrupted.
"""
from __future__ import annotations
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys

from clean_stage import STATE_ROOT, no_duplicates
from fi_public_enrollment_stage import protected_read
from replacement_awg_policy import NODE, pool
import replacement_awg_runtime as runtime
from replacement_awg_service import require_running
import replacement_awg_guard as guard

RUN = Path("/run")
FORWARD = Path("/proc/sys/net/ipv4/ip_forward")
CHAINS=(("filter","INPUT"),("filter","FORWARD"),("nat","POSTROUTING"))

class EgressError(ValueError):
    pass

def require(condition, reason):
    if not condition:
        raise EgressError(reason)

def identity(node):
    require(NODE.fullmatch(node.name),"Invalid replacement node")
    return "mneby-replacement-awg-"+node.name

def paths(node,run):
    tag=identity(node)
    return run/(tag+".lock"),run/(tag+".json")

def rules(node, network, iface):
    net=str(pool(network))
    require(isinstance(iface,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}",iface) and iface not in {"lo","awg0"},
            "Invalid approved egress interface")
    mark=["-m","comment","--comment",identity(node)]
    return [
        ("filter","INPUT",["-i",iface,"-p","udp","--dport","51821",*mark,"-j","ACCEPT"]),
        ("filter","FORWARD",["-i","awg0","-o",iface,"-s",net,*mark,"-j","ACCEPT"]),
        ("filter","FORWARD",["-i",iface,"-o","awg0","-d",net,"-m","conntrack","--ctstate","RELATED,ESTABLISHED",*mark,"-j","ACCEPT"]),
        ("nat","POSTROUTING",["-o",iface,"-s",net,*mark,"-j","MASQUERADE"]),
    ]

def ipt(runner,table,op,chain,args=(),*,check=True):
    return runner(["iptables","-w","5","-t",table,op,chain,*args],check=check,
                  text=True,capture_output=True,timeout=12)

def owned_rules(node,runner):
    """List rules carrying our exact marker in known chains; never glob names."""
    tag=identity(node)
    result=[]
    for table,chain in CHAINS:
        raw=ipt(runner,table,"-S",chain).stdout
        for line in raw.splitlines():
            words=shlex.split(line)
            if words[:2]!=["-A",chain]:
                continue
            comments=[words[j+1] for j,i in enumerate(words[:-1]) if i=="--comment"]
            if comments==[tag]:
                result.append((table,chain,words[2:]))
    return result

def remove_owned(node,runner):
    # Delete every exact tagged rule, including duplicates; leave other chains
    # and any different comment untouched. Re-list to verify actual cleanup.
    observed=owned_rules(node,runner)
    for table,chain,args in reversed(observed):
        ipt(runner,table,"-D",chain,args)
    require(not owned_rules(node,runner),"Owned firewall rule survived cleanup")

@contextlib.contextmanager
def lock(node,run):
    lock_path,_=paths(node,run)
    fd=os.open(lock_path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        meta=os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and
                not meta.st_mode&0o077 and meta.st_nlink==1,"Unsafe egress lock")
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)

def load_state(node,path):
    if not path.exists() and not path.is_symlink():
        return None
    state=json.loads(protected_read(path,4096),object_pairs_hook=no_duplicates)
    require(type(state) is dict and set(state)=={"schema_version","node_id","pool","iface","previous_forward"}
            and type(state["schema_version"]) is int and state["schema_version"]==1
            and state["node_id"]==node.name and state["previous_forward"] in ("0","1"),
            "Invalid egress state")
    rules(node,state["pool"],state["iface"])
    return state

def record(path,state):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as stream:
        json.dump(state,stream,sort_keys=True);stream.flush();os.fsync(stream.fileno())

def forwarding(path):
    current=path.read_text().strip()
    require(current in ("0","1"),"Unknown IPv4 forwarding state")
    return current

def set_forward(runner,path,value):
    runner(["sysctl","-w","net.ipv4.ip_forward="+value],check=True,
           capture_output=True,text=True,timeout=12)
    require(forwarding(path)==value,"IPv4 forwarding change not verified")

def _down(node,path,forward,runner):
    # No signed runtime is required for teardown; a corrupt state cannot keep
    # scoped firewall/NAT rules active. Never guess a prior global sysctl.
    try:
        old=load_state(node,path)
    except (OSError,ValueError,TypeError):
        remove_owned(node,runner)
        raise EgressError("Corrupt egress state; owned rules removed; review forwarding")
    remove_owned(node,runner)
    if old is not None:
        if old["previous_forward"]=="0":
            set_forward(runner,forward,"0")
        path.unlink()
    return {"network_enabled":False,"rolled_back":old is not None,"published":False}

def down(node,*,run=RUN,forward=FORWARD,runner=subprocess.run):
    with lock(node,run):
        return _down(node,paths(node,run)[1],forward,runner)

def verify_active(node,approval,*,run=RUN,forward=FORWARD,runner=subprocess.run):
    old=load_state(node,paths(node,run)[1])
    expected=rules(node,approval["approved_pool"],approval["approved_egress"])
    require(old is not None and old["pool"]==approval["approved_pool"] and
            old["iface"]==approval["approved_egress"] and forwarding(forward)=="1" and
            len(owned_rules(node,runner))==len(expected) and
            all(ipt(runner,t,"-C",c,a,check=False).returncode==0 for t,c,a in expected),
            "Active egress not verified")
    guard.verify(node,approval=approval,runner=runner)
    return {"network_enabled":True,"published":False}

def up(node,*,run=RUN,forward=FORWARD,runner=subprocess.run):
    approval=runtime.validate(node,runner=runner)
    expected=rules(node,approval["approved_pool"],approval["approved_egress"])
    with lock(node,run):
        require_running(node,runner=runner)
        guard.verify(node,approval=approval,runner=runner)
        path=paths(node,run)[1]
        try:
            old=load_state(node,path)
        except (OSError,ValueError,TypeError):
            _down(node,path,forward,runner)
            raise
        if old is not None:
            if (old["pool"]!=approval["approved_pool"] or old["iface"]!=approval["approved_egress"] or
                len(owned_rules(node,runner))!=len(expected) or forwarding(forward)!="1" or
                any(ipt(runner,t,"-C",c,a,check=False).returncode!=0 for t,c,a in expected)):
                _down(node,path,forward,runner)
                raise EgressError("Active egress drifted; rolled back")
            return {"network_enabled":True,"already_up":True,"published":False}
        if owned_rules(node,runner):
            remove_owned(node,runner)
            raise EgressError("Unexpected orphan rules removed; retry only after review")
        original=forwarding(forward)
        record(path,{"schema_version":1,"node_id":node.name,"pool":approval["approved_pool"],
                     "iface":approval["approved_egress"],"previous_forward":original})
        try:
            for table,chain,args in expected:
                ipt(runner,table,"-I",chain,["1",*args])
            set_forward(runner,forward,"1")
            require_running(node,runner=runner)
            guard.verify(node,approval=approval,runner=runner)
            require(len(owned_rules(node,runner))==len(expected) and
                    all(ipt(runner,t,"-C",c,a,check=False).returncode==0 for t,c,a in expected),
                    "Egress rule installation not verified")
        except BaseException:
            _down(node,path,forward,runner)
            raise
    return {"network_enabled":True,"already_up":False,"published":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    p.add_argument("--mode",required=True,choices=("validate","up","down"))
    a=p.parse_args()
    try:
        require(os.geteuid()==0 and NODE.fullmatch(a.node_id),"Replacement-only root command")
        node=STATE_ROOT/a.node_id
        if a.mode=="down":
            result=down(node)
        elif a.mode=="up":
            result=up(node)
        else:
            report=runtime.validate(node)
            rules(node,report["approved_pool"],report["approved_egress"])
            result={"validated":True,"published":False}
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_EGRESS_BLOCKED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

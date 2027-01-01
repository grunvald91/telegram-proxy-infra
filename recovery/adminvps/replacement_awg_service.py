#!/usr/bin/env python3
"""Signed replacement AWG apply, reconcile and expiry watchdog.

These entry points need separately reviewed, already-active systemd services.
Staging installs code only; no activation or publication occurs on enrollment.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from clean_stage import STATE_ROOT, no_duplicates
from fi_public_enrollment_stage import protected_read
from replacement_awg_policy import NODE
import replacement_awg_runtime as runtime
import replacement_awg_grants as lease
import replacement_awg_guard as guard
from awg_peer_grants import (OfflineClock, LedgerLock,
    verify_signature, pinned_controller_key, signed_node_receipt, assert_runtime_peers)

def units(node_id):
    lease.require(NODE.fullmatch(node_id),"Invalid replacement unit identity")
    return ("mnebyvpn-replacement-awg@"+node_id+".service",
            "mnebyvpn-replacement-awg-watchdog@"+node_id+".service")

def active(unit, *, runner=subprocess.run):
    return runner(["systemctl","is-active","--quiet",unit],capture_output=True,
                  check=False,timeout=10).returncode==0

def require_running(node, *, runner=subprocess.run):
    lease.require(all(active(u,runner=runner) for u in units(node.name)),
                  "Signed replacement AWG and its watchdog must already be running")

def fail_closed(node, *, runner=subprocess.run):
    # Non-blocking avoids dependency deadlocks if called from the watchdog.
    runner(["systemctl","stop","--no-block",units(node.name)[0]],
           check=False,capture_output=True,timeout=15)

def admit(node, *, runner=subprocess.run):
    approval=runtime.validate(node,runner=runner)
    guard.verify(node,approval=approval,runner=runner)
    return lease.LeasePolicy(node.name,approval),approval

def load_state(node, policy):
    path=node/"amneziawg/replacement-peer-grants.json"
    return (policy.check_state(json.loads(protected_read(path,lease.MAX_LEDGER_BYTES),
            object_pairs_hook=no_duplicates)) if path.exists() or path.is_symlink() else policy.empty())

def save_state(path, state):
    payload=(json.dumps(state,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
    lease.require(len(payload)<=lease.MAX_LEDGER_BYTES,"Replacement ledger capacity exceeded")
    if path.exists() or path.is_symlink():
        protected_read(path,lease.MAX_LEDGER_BYTES)
    fd,temp=tempfile.mkstemp(prefix=".replacement-ledger-",dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(payload); stream.flush(); os.fsync(stream.fileno())
        os.replace(temp,path)
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temp).unlink(missing_ok=True)

def synchronize(node, policy, approval, state, now, *, runner=subprocess.run):
    """Reconcile validated peers and compare live keys AND exact /32 addresses."""
    require_running(node,runner=runner)
    peers=policy.active_peers(state,now)
    config=node/"amneziawg/awg0.conf"
    lease.require(hashlib.sha256(protected_read(config,100000)).hexdigest()==approval["approved_config_sha256"],
                  "Approved config changed before sync")
    base=runner([str(runtime.BIN/"awg-quick"),"strip",str(config)],capture_output=True,
                check=True,text=True,timeout=15).stdout
    rendered=policy.render(base,peers)
    fd,path=tempfile.mkstemp(prefix=".replacement-sync-",dir=node/"amneziawg")
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"w") as out:out.write(rendered)
        runner([str(runtime.BIN/"awg"),"syncconf","awg0",path],capture_output=True,
               check=True,text=True,timeout=15)
    finally:
        Path(path).unlink(missing_ok=True)
    assert_runtime_peers(peers,runner=runner)
    require_running(node,runner=runner)
    return peers

def apply(node, command_path, *, runner=subprocess.run):
    with LedgerLock(node):
        policy,approval=admit(node,runner=runner)
        require_running(node,runner=runner)
        path=node/"amneziawg/replacement-peer-grants.json"
        clock=OfflineClock(node/"amneziawg/replacement-clock-highwater.json")
        now=clock.now()
        state=load_state(node,policy)
        command=json.loads(protected_read(command_path,4096),object_pairs_hook=no_duplicates)
        policy.check_command(command,now)
        verify_signature(command,pinned_controller_key(node),runner=runner)
        planned=policy.transition(state,command,now)
        try:
            save_state(path,planned)
            peers=synchronize(node,policy,approval,planned,now,runner=runner)
            receipt=signed_node_receipt(node,command,runner=runner)
            require_running(node,runner=runner)
        except BaseException:
            fail_closed(node,runner=runner)
            raise
    return {"node_id":node.name,"applied":True,"active_peers":len(peers),
            "node_receipt":receipt,"published":False}

def watchdog(node, *, runner=subprocess.run, sleeper=time.sleep, monotonic=time.monotonic):
    """Every 2s check expiry and live peer IPs; periodically revalidate admission.

    Any validation, synchronization, clock or unit failure requests teardown.
    The separately reviewed unit must also have fail-closed ExecStopPost.
    """
    try:
        policy,approval=admit(node,runner=runner)
        refreshed=monotonic()
        previous=None
        with LedgerLock(node):
            clock=OfflineClock(node/"amneziawg/replacement-clock-highwater.json")
        while True:
            with LedgerLock(node):
                require_running(node,runner=runner)
                if monotonic()-refreshed>=15:
                    policy,approval=admit(node,runner=runner)
                    refreshed=monotonic()
                state=load_state(node,policy)
                now=clock.now()
                peers=policy.active_peers(state,now)
                if peers!=previous:
                    synchronize(node,policy,approval,state,now,runner=runner)
                    previous=peers
                else:
                    assert_runtime_peers(peers,runner=runner)
            sleeper(2)
    finally:
        fail_closed(node,runner=runner)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    p.add_argument("--mode",required=True,choices=("apply","watchdog"))
    p.add_argument("--command",type=Path)
    a=p.parse_args()
    try:
        lease.require(os.geteuid()==0 and NODE.fullmatch(a.node_id),"Root replacement runtime required")
        node=STATE_ROOT/a.node_id
        if a.mode=="apply":
            lease.require(a.command is not None,"Signed command required")
            print(json.dumps(apply(node,a.command),sort_keys=True))
        else:
            lease.require(a.command is None,"Watchdog accepts no external command")
            watchdog(node)
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_SERVICE_BLOCKED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

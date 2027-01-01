#!/usr/bin/env python3
"""Backup-gated signed AWG runtime activation on a distinct replacement only.

Export returns public node-attested staged material, never private keys. A
trusted controller must issue a separate reviewed approval. Activation starts
only the three replacement units, proves peerless local runtime, and persists
them; no customer access, DNS or controller DB publication occurs here.
"""
from __future__ import annotations
import argparse
import base64
import contextlib
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from clean_stage import STATE_ROOT,no_duplicates
from fi_public_enrollment_stage import protected_dir,protected_read,write_once
from replacement_awg_policy import NODE
import replacement_awg_policy as policy
import replacement_awg_runtime as runtime
import replacement_awg_units as units
import replacement_awg_egress as egress
import replacement_awg_guard as guard
from awg_peer_grants import assert_runtime_peers

RUN=Path("/run")
FILES=("manifest.json","amneziawg/manifest.json")
class ActivationError(ValueError):pass

def require(ok,reason):
    if not ok:raise ActivationError(reason)

def approval_file(node):
    return node/"amneziawg/replacement-approval.json"

def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")

def call(runner,args,*,check=True,timeout=60):
    return runner(args,check=check,capture_output=True,text=True,timeout=timeout)

def unit_state(unit,state,runner):
    return call(runner,["systemctl",state,"--quiet",unit],check=False,timeout=12).returncode==0

def assert_idle(node,run,runner,*,stage=True):
    require(not any(unit_state(u,s,runner) for u in units.units(node.name) for s in ("is-active","is-enabled")),
            "Replacement systemd units already active/enabled")
    require(not units.interface_present(runner),"Preexisting AWG interface")
    require(not units.marker_path(node,run).exists() and not units.marker_path(node,run).is_symlink() and
            not egress.paths(node,run)[1].exists() and not egress.paths(node,run)[1].is_symlink() and
            not guard.owned(node,runner) and not egress.owned_rules(node,runner),
            "Replacement runtime ownership/rules already present")
    if stage:
        for p in (approval_file(node),node/"amneziawg/replacement-peer-grants.json"):
            require(not p.exists() and not p.is_symlink(),"Existing approval or ledger; manual review")

@contextlib.contextmanager
def lock(node,run):
    require(NODE.fullmatch(node.name),"Invalid replacement identity")
    fd=os.open(run/("mneby-replacement-activate-"+node.name+".lock"),
               os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        meta=os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o077 and
                meta.st_nlink==1,"Unsafe activation lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)

def sign_material(node,material,node_pub,*,runner=subprocess.run):
    private=node/"identity/node-private.pk8"
    protected_read(private,256)
    derived=runner(["/usr/bin/openssl","pkey","-inform","DER","-in",str(private),
                    "-pubout","-outform","DER"],check=True,capture_output=True,timeout=8).stdout
    require(derived==node_pub,"Node public and private enrollment identity mismatch")
    with tempfile.TemporaryDirectory(prefix="replacement-material-") as tmp:
        path=Path(tmp)/"digest";path.write_bytes(policy.attestation_message(material))
        raw=runner(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(private),"-keyform","DER",
                    "-rawin","-in",str(path)],check=True,capture_output=True,timeout=8).stdout
    require(len(raw)==64,"Invalid node attestation")
    return {"material":material,"materialSha256":policy.material_digest(material),
            "nodeSignature":base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")}

def export_material(node,*,run=RUN,runner=subprocess.run):
    args,entries,material=runtime.context(node,staged=True,runner=runner)
    assert_idle(node,run,runner)
    units.install_units(node.name,install=False,runner=runner)
    runtime.verify_backend(args,entries,runner=runner)
    return sign_material(node,material,args[5],runner=runner)

def preflight(node,source,*,run=RUN,runner=subprocess.run):
    args,entries,material=runtime.context(node,staged=True,runner=runner)
    approval=runtime.read_json(source,4096)
    require(approval.get("approvalRevision")==1,"First replacement activation requires revision 1")
    runtime.admit_context(args,entries,material,approval,runner=runner)
    assert_idle(node,run,runner)
    units.install_units(node.name,install=False,runner=runner)
    return args,approval,material

def backup(node):
    path=node/"replacement-awg-backup"
    protected_dir(path,create=True)
    for relative in FILES:
        raw=protected_read(node/relative,10000)
        write_once(path/relative.replace("/","__"),raw,install=True)
    return path

def replace(path,data):
    # Read first: no symlinks, no untrusted file/metadata or missing target.
    protected_read(path,10000)
    fd,temp=tempfile.mkstemp(prefix=".replacement-activation-",dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.replace(temp,path)
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:Path(temp).unlink(missing_ok=True)

def configure(node,args,approval,material,*,runner=subprocess.run):
    target,trust,manifest,awg,conf,node_pub,controller_pub=args
    promoted=manifest|{"state":"active","activation_enabled":True,"registration_enabled":True}
    promoted_awg=awg|{"state":"active","activation_enabled":True,"peers_enabled":True,
                      "subscribers_enabled":False}
    # Verify the in-memory promoted identity before any manifest change.
    policy.admit(approval,target,trust,promoted,promoted_awg,conf,node_pub,controller_pub,
                 egress_interface=material["egressInterface"])
    require(runtime.read_json(node/"manifest.json")==manifest and
            runtime.read_json(node/"amneziawg/manifest.json")==awg,"Staged manifest drifted")
    write_once(approval_file(node),encoded(approval),install=True)
    replace(node/"manifest.json",encoded(promoted))
    replace(node/"amneziawg/manifest.json",encoded(promoted_awg))
    runtime.validate(node,runner=runner)

def verify_live(node,*,persistent,run=RUN,runner=subprocess.run):
    approval=runtime.validate(node,runner=runner)
    require(all(unit_state(u,"is-active",runner) for u in units.units(node.name)),
            "Replacement unit inactive")
    if persistent:
        require(all(unit_state(u,"is-enabled",runner) for u in units.units(node.name)),
                "Replacement unit not persistent")
    require(units.interface_present(runner),"AWG interface missing")
    port=call(runner,[str(runtime.BIN/"awg"),"show","awg0","listen-port"],timeout=12).stdout.strip()
    require(port=="51821","Unexpected AWG listen port")
    assert_runtime_peers([],runner=runner)
    raw=call(runner,["ip","-j","-4","addr","show","dev","awg0"],timeout=12).stdout
    addresses={str(a.get("local"))+"/"+str(a.get("prefixlen")) for i in json.loads(raw) for a in i.get("addr_info",[])}
    require(addresses=={str(policy.pool(approval["approved_pool"]).network_address+1)+"/24"},"AWG interface address drift")
    guard.verify(node,approval=approval,runner=runner)
    egress.verify_active(node,approval,run=run,runner=runner)
    return {"node_id":node.name,"awg":True,"watchdog":True,"egress":True,"peerless":True,
            "persistent":persistent,"published":False}

def rollback(node,back,*,run=RUN,runner=subprocess.run):
    for unit in reversed(units.units(node.name)):
        call(runner,["systemctl","stop",unit],check=False)
        call(runner,["systemctl","disable",unit],check=False,timeout=20)
    egress.down(node,run=run,runner=runner)
    units.down(node,run=run,runner=runner)
    assert_idle(node,run,runner,stage=False)
    for relative in FILES:
        replace(node/relative,protected_read(back/relative.replace("/","__"),10000))
    p=approval_file(node)
    if p.exists() or p.is_symlink():
        protected_read(p,4096)
        p.unlink()
    runtime.context(node,staged=True,runner=runner)

def activate(node,source,*,run=RUN,runner=subprocess.run):
    with lock(node,run):
        args,approval,material=preflight(node,source,run=run,runner=runner)
        back=backup(node)
        try:
            configure(node,args,approval,material,runner=runner)
            for unit in units.units(node.name):
                call(runner,["systemctl","start",unit],timeout=65)
            verify_live(node,persistent=False,run=run,runner=runner)
            for unit in units.units(node.name):
                call(runner,["systemctl","enable",unit],timeout=20)
            return verify_live(node,persistent=True,run=run,runner=runner)
        except BaseException:
            rollback(node,back,run=run,runner=runner)
            raise

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    p.add_argument("--mode",required=True,choices=("export","plan","activate"))
    p.add_argument("--approval",type=Path)
    a=p.parse_args()
    try:
        require(os.geteuid()==0 and NODE.fullmatch(a.node_id),"Replacement-only root action")
        node=STATE_ROOT/a.node_id
        if a.mode=="export":
            require(a.approval is None,"Export accepts no approval")
            with lock(node,RUN):
                result=export_material(node)
        elif a.mode=="plan":
            require(a.approval is not None,"Signed approval required")
            preflight(node,a.approval)
            result={"node_id":node.name,"activation_plan_verified":True,"started":False,"published":False}
        else:
            require(a.approval is not None and os.environ.get("MNEBYVPN_REPLACEMENT_ACTIVATION")=="enabled",
                    "Explicit signed replacement activation gate required")
            result=activate(node,a.approval)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_ACTIVATION_BLOCKED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

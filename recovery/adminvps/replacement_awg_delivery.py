#!/usr/bin/env python3
"""Replacement-specific restricted SSH delivery for a reviewed synthetic peer.

No interactive shell access, no arbitrary signed customer entitlement, no DB
mutation. Separate SSH key and fixed .253 test address; production delivery
needs a separate reviewed controller/IPAM release.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from clean_stage import STATE_ROOT,no_duplicates,read_target,SHA
from enrollment_stage import validate_trust,load_trust
from fi_public_enrollment_stage import (protected_dir,protected_read,parse_ssh_pub,
    authorized_key,write_once)
from replacement_awg_policy import NODE
import replacement_awg_runtime as runtime
import replacement_awg_service as service
import replacement_awg_units as units
import replacement_awg_egress as egress
import awg_peer_grants as common
import replacement_awg_synthetic_profile as profile

APP=Path("/opt/mnebyvpn-nodekit/replacement-runtime")
MAX_COMMAND=4096
PREFLIGHT=b"MNEBYVPN_REPLACEMENT_AWG_DELIVERY_PREFLIGHT_V1\n"
FIELDS={"schema_version","node_id","stage_hostname","delivery_ssh_public","delivery_ssh_sha256",
        "synthetic_entitlement_id","synthetic_peer_sha256","approved_for_synthetic_delivery","subscriber_publication_allowed"}

class DeliveryError(ValueError):pass

def require(ok,reason):
    if not ok:raise DeliveryError(reason)

def binding(target,trust,record):
    controller,enrollment=validate_trust(target,trust)
    require(type(record) is dict and set(record)==FIELDS and type(record["schema_version"]) is int and
            record["schema_version"]==1 and record["node_id"]==target["node_id"] and
            record["stage_hostname"]==target["stage_hostname"] and
            record["approved_for_synthetic_delivery"] is True and record["subscriber_publication_allowed"] is False and
            common.valid_uuid(record["synthetic_entitlement_id"]) and
            all(isinstance(record[k],str) and SHA.fullmatch(record[k]) for k in ("delivery_ssh_sha256","synthetic_peer_sha256")),
            "Reviewed synthetic delivery binding missing")
    key=record["delivery_ssh_public"]
    require(isinstance(key,str) and len(key.split())==2 and key.startswith("ssh-ed25519 "),
            "Plain dedicated SSH public key required")
    parsed=parse_ssh_pub(key.encode("ascii"))
    raw=base64.b64decode(parsed,validate=True)
    require(key=="ssh-ed25519 "+parsed and hashlib.sha256(raw).hexdigest()==record["delivery_ssh_sha256"] and
            parsed!=enrollment and raw[-32:]!=controller[-32:] and
            hashlib.sha256(bytes.fromhex("302a300506032b6570032100")+raw[-32:]).hexdigest()!=trust["node_public_sha256"],
            "Delivery key differs from reviewed pin or reuses another identity")
    return parsed

def forced_line(node_id,key):
    require(NODE.fullmatch(node_id),"Replacement delivery identity required")
    parse_ssh_pub(("ssh-ed25519 "+key).encode("ascii"))
    return (f'restrict,command="/usr/bin/python3 {APP}/replacement_awg_delivery.py --node-id {node_id} --mode serve" '
            f'ssh-ed25519 {key} nodekit-{node_id}-synthetic-awg\n').encode("ascii")

def verify_runtime(node,*,runner=subprocess.run):
    policy,approval=service.admit(node,runner=runner)
    service.require_running(node,runner=runner)
    require(service.active(units.units(node.name)[2],runner=runner),"Replacement egress unit inactive")
    egress.verify_active(node,approval,runner=runner)
    return policy

def stage(node,target,trust,record,*,ssh_dir=Path("/root/.ssh"),install,runner=subprocess.run):
    key=binding(target,trust,record)
    require(node.name==target["node_id"],"Wrong replacement path")
    # Durable local target/trust, active signed runtime and exact firewall must
    # match the independently reviewed inputs before installing SSH delivery.
    require(runtime.read_json(node/"replacement-target.json",4096)==target and
            runtime.read_json(node/"replacement-trust.json",4096)==trust,"Durable pins differ")
    verify_runtime(node,runner=runner)
    protected_dir(node)
    write_once(node/"replacement-delivery.json",(json.dumps(record,sort_keys=True,separators=(",",":"))+"\n").encode(),install=install)
    authorized_key(ssh_dir,forced_line(node.name,key),key,install=install)
    return {"node_id":node.name,"synthetic_delivery_staged":True,"published":False}

def checked_command(data,node,record,policy,now):
    require(isinstance(data,bytes) and 0<len(data)<=MAX_COMMAND and data.endswith(b"\n") and data.count(b"\n")==1,
            "One bounded JSON frame required")
    command=json.loads(data,object_pairs_hook=no_duplicates)
    policy.check_command(command,now)
    peer=base64.b64decode(command["peerPublicKey"],validate=True)
    require(command["entitlementId"]==record["synthetic_entitlement_id"] and
            hashlib.sha256(peer).hexdigest()==record["synthetic_peer_sha256"] and
            command["clientIpv4"]==str(policy.network.network_address+253) and
            (command["op"]=="revoke" or common.utc_seconds(command["expiresAt"])<=now+300),
            "Only fixed reviewed synthetic peer and bounded 5min grant are allowed")
    return command

def handle(node,data,*,run=Path("/run"),now=None,runner=subprocess.run):
    target=runtime.read_json(node/"replacement-target.json",4096)
    trust=runtime.read_json(node/"replacement-trust.json",4096)
    record=runtime.read_json(node/"replacement-delivery.json",4096)
    binding(target,trust,record)
    policy=verify_runtime(node,runner=runner)
    if data==PREFLIGHT:
        return {"node_id":node.name,"synthetic_channel":True,"active":True,"published":False}
    require(isinstance(data,bytes) and 0<len(data)<=MAX_COMMAND and data.endswith(b"\n") and data.count(b"\n")==1,"One bounded frame required")
    request=json.loads(data,object_pairs_hook=no_duplicates)
    if type(request) is dict and set(request)==profile.REQ:
        return profile.export(node,request,target,trust,record,policy,now=now,runner=runner)
    command=checked_command(data,node,record,policy,time.time() if now is None else now)
    # The actual service rechecks signed runtime, signature, revision/expiry,
    # live peers and watchdog under its own ledger lock.
    with tempfile.TemporaryDirectory(prefix="replacement-awg-command-",dir=run) as temp:
        path=Path(temp)/"command.json"
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(data)
        result=service.apply(node,path,runner=runner)
    receipt=result.get("node_receipt")
    require(result.get("applied") is True and result.get("published") is False and
            result.get("node_id")==node.name and isinstance(receipt,dict) and
            all(receipt.get(k)==command[k] for k in ("nodeId","op","entitlementId","revision")) and
            receipt.get("commandSha256")==hashlib.sha256(common.signed_message(command)).hexdigest(),
            "Signed application receipt absent or mismatched")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    p.add_argument("--mode",required=True,choices=("plan","stage","check","serve"))
    for field in ("target","trust","review"):
        p.add_argument("--"+field,type=Path)
    a=p.parse_args()
    try:
        require(os.geteuid()==0 and NODE.fullmatch(a.node_id),"Root replacement identity required")
        node=STATE_ROOT/a.node_id
        if a.mode=="serve":
            require(a.target is None and a.trust is None and a.review is None and
                    os.environ.get("SSH_ORIGINAL_COMMAND")=="false","Forced transport required; no external overrides")
            data=sys.stdin.buffer.read(MAX_COMMAND+1)
            result=handle(node,data)
        else:
            require(all((a.target,a.trust,a.review)),"Reviewed public metadata required")
            target=read_target(a.target);trust=load_trust(a.trust)
            record=json.loads(protected_read(a.review,4096),object_pairs_hook=no_duplicates)
            require(target["node_id"]==a.node_id,"Different delivery target")
            if a.mode=="plan":
                binding(target,trust,record)
                result={"node_id":node.name,"review_valid":True,"published":False}
            else:
                require(os.environ.get("MNEBYVPN_REPLACEMENT_SYNTHETIC_DELIVERY")=="enabled",
                        "Separate synthetic delivery stage gate required")
                result=stage(node,target,trust,record,install=a.mode=="stage")
        print(json.dumps(result,separators=(",",":"),sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_DELIVERY_DENIED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

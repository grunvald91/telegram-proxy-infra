#!/usr/bin/env python3
"""Pool-bound replacement lease admission; dry-run only, no live peer mutation.

The signed lease/receipt ABI, clock, signature verification and limits are
shared with the existing Nodekit. Only the replacement's independently
approved runtime pool may authorize a client address. Legacy FI remains intact.
"""
from __future__ import annotations
import argparse
import copy
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import time

import awg_peer_grants as common
from clean_stage import STATE_ROOT, no_duplicates
from fi_public_enrollment_stage import protected_read
from replacement_awg_policy import NODE, pool
import replacement_awg_runtime as runtime

MAX_LEDGER_BYTES=65536

class LeaseError(ValueError):
    pass

def require(ok, reason):
    if not ok:
        raise LeaseError(reason)

class LeasePolicy:
    """Only constructed from a verified local replacement runtime report.

    The production entry point never accepts a caller-specified pool or key.
    """
    def __init__(self, node_id, approval):
        require(NODE.fullmatch(node_id) and approval.get("node_id")==node_id and
                approval.get("production_approval")=="signed" and
                approval.get("mode")=="production" and approval.get("source_verified") is True and
                approval.get("customer_release") is False,
                "Signed active unpublished runtime required")
        self.node_id=node_id
        self.network=pool(approval.get("approved_pool"))

    def valid_address(self, value):
        if not isinstance(value,str):
            return False
        try:
            address=ipaddress.IPv4Address(value)
        except ValueError:
            return False
        return str(address)==value and self.network.network_address+1<address<self.network.broadcast_address

    def valid_peer_key(self, value):
        return common.valid_key(value) and value!="A"*43+"="

    def empty(self):
        return {"schema_version":1,"node_id":self.node_id,"pool":str(self.network),"grants":{}}

    def check_state(self, state):
        require(type(state) is dict and set(state)==set(self.empty()) and
                type(state["schema_version"]) is int and state["schema_version"]==1 and
                state["node_id"]==self.node_id and state["pool"]==str(self.network) and
                type(state["grants"]) is dict and len(state["grants"])<=common.MAX_PEERS,
                "Invalid or wrong-pool ledger")
        keys,ips=set(),set()
        for uid,row in state["grants"].items():
            require(common.valid_uuid(uid) and type(row) is dict and set(row)==common.ROW_FIELDS and
                    type(row["revision"]) is int and 1<=row["revision"]<=1_000_000_000 and
                    type(row["enabled"]) is bool and self.valid_peer_key(row["peerPublicKey"]) and
                    self.valid_address(row["clientIpv4"]) and
                    row["clientIpv4"] not in ips and row["peerPublicKey"] not in keys,
                    "Invalid or duplicate persisted lease")
            if row["enabled"]:
                common.utc_seconds(row["expiresAt"])
            else:
                require(row["expiresAt"] is None,"Revoked lease has expiry")
            keys.add(row["peerPublicKey"]);ips.add(row["clientIpv4"])
        return state

    def check_command(self, command, now):
        require(type(command) is dict and set(command)==common.CMD_FIELDS and
                command["nodeId"]==self.node_id and command["op"] in ("grant","revoke") and
                common.valid_uuid(command["entitlementId"]) and
                type(command["revision"]) is int and 1<=command["revision"]<=1_000_000_000 and
                self.valid_peer_key(command["peerPublicKey"]) and self.valid_address(command["clientIpv4"]) and
                isinstance(command["nonce"],str) and common.NONCE.fullmatch(command["nonce"]) and
                isinstance(command["signature"],str) and common.SIGNATURE.fullmatch(command["signature"]),
                "Invalid or cross-pool signed command")
        require(abs(now-common.utc_seconds(command["issuedAt"]))<=45,"Stale signed command")
        if command["op"]=="grant":
            require(now<common.utc_seconds(command["expiresAt"])<=now+common.MAX_LEASE_SECONDS,
                    "Invalid grant expiration")
        else:
            require(command["expiresAt"] is None,"Revoke cannot extend expiration")

    def transition(self, state, command, now):
        self.check_command(command,now)
        updated=copy.deepcopy(self.check_state(state))
        grants=updated["grants"];uid=command["entitlementId"];old=grants.get(uid)
        if old is not None:
            require(command["revision"]>old["revision"] and command["peerPublicKey"]==old["peerPublicKey"] and
                    command["clientIpv4"]==old["clientIpv4"],"Replay or implicit credential rotation")
        else:
            require(command["op"]=="grant" and len(grants)<common.MAX_PEERS,"Unknown revoke or at capacity")
        for key,row in grants.items():
            require(key==uid or (row["peerPublicKey"]!=command["peerPublicKey"] and
                                row["clientIpv4"]!=command["clientIpv4"]),"Credential/address collision")
        grants[uid]={"revision":command["revision"],"peerPublicKey":command["peerPublicKey"],
                     "clientIpv4":command["clientIpv4"],"enabled":command["op"]=="grant",
                     "expiresAt":command["expiresAt"]}
        return self.check_state(updated)

    def active_peers(self, state, now):
        return sorted([{"public_key":r["peerPublicKey"],"allowed_ips":r["clientIpv4"]+"/32"}
                       for r in self.check_state(state)["grants"].values()
                       if r["enabled"] and common.utc_seconds(r["expiresAt"])>now],
                      key=lambda p:p["allowed_ips"])

    def render(self, base, peers):
        require(isinstance(base,str) and base.count("[Interface]")==1 and "[Peer]" not in base and
                "PrivateKey = " in base and "HeaderProtectionKey = " in base,"Invalid stripped baseline")
        result=[base.rstrip()+"\n"];keys=set();ips=set()
        for p in peers:
            require(type(p) is dict and set(p)=={"public_key","allowed_ips"} and
                    self.valid_peer_key(p["public_key"]) and isinstance(p["allowed_ips"],str) and
                    p["allowed_ips"].endswith("/32") and self.valid_address(p["allowed_ips"][:-3]) and
                    p["public_key"] not in keys and p["allowed_ips"] not in ips,"Invalid runtime peer")
            keys.add(p["public_key"]);ips.add(p["allowed_ips"])
            result.append(f"\n[Peer]\nPublicKey = {p['public_key']}\nAllowedIPs = {p['allowed_ips']}\n")
        return "".join(result)

def plan(node:Path, command_path:Path, *, now=None):
    """Read-only dry run against the protected current ledger and actual key."""
    admission=runtime.validate(node)
    policy=LeasePolicy(node.name,admission)
    ledger=node/"amneziawg/replacement-peer-grants.json"
    state=(json.loads(protected_read(ledger,MAX_LEDGER_BYTES),object_pairs_hook=no_duplicates)
           if ledger.exists() or ledger.is_symlink() else policy.empty())
    command=json.loads(protected_read(command_path,4096),object_pairs_hook=no_duplicates)
    now=time.time() if now is None else now
    policy.check_command(command,now)
    # This is the same key verified by runtime.validate and the signed pins.
    common.verify_signature(command,common.pinned_controller_key(node))
    return policy,policy.transition(state,command,now),now

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    p.add_argument("--command",type=Path,required=True)
    a=p.parse_args()
    try:
        require(NODE.fullmatch(a.node_id),"Replacement identity required")
        policy,state,now=plan(STATE_ROOT/a.node_id,a.command)
        print(json.dumps({"node_id":a.node_id,"verified":True,"planned_active_peers":len(policy.active_peers(state,now)),
                          "applied":False,"published":False},sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_LEASE_BLOCKED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

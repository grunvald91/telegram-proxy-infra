#!/usr/bin/env python3
"""Read-only signed AWG runtime guard for independently reviewed replacements.

Never accepts the legacy FI identity, a caller-selected pool/interface, or an
unsigned production state. Does not activate systemd, configure egress or
release customers; those are separate gates.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import stat
import subprocess
import sys

from clean_stage import no_duplicates, PROTECTED, STATE_ROOT
from fi_public_enrollment_stage import protected_dir, protected_read
from install_components import safe_dir, digest
import replacement_awg_policy as policy

BIN = Path("/opt/mnebyvpn-amneziawg")

def require(condition, reason):
    if not condition:
        raise policy.ReplacementAdmissionError(reason)

def read_json(path, limit=10000):
    result=json.loads(protected_read(path, limit), object_pairs_hook=no_duplicates)
    require(type(result) is dict,"Invalid protected runtime record")
    return result

def observe_network(target, *, runner=subprocess.run):
    def ip(*args):
        return json.loads(runner(["/usr/sbin/ip","-j","-4",*args],
                                 check=True,capture_output=True,text=True,timeout=8).stdout)
    interfaces=ip("addr","show")
    routes=ip("route","show","default")
    require(type(interfaces) is list and type(routes) is list and len(routes)==1,
            "Exactly one observed IPv4 default route required")
    route=routes[0]
    iface=route.get("dev")
    require(route.get("dst")=="default" and isinstance(iface,str) and
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}",iface) and iface not in {"lo","awg0"},
            "Invalid default egress interface")
    all_addresses={a.get("local") for i in interfaces for a in i.get("addr_info",[])}
    specific={a.get("local") for i in interfaces if i.get("ifname")==iface for a in i.get("addr_info",[])}
    require(not all_addresses.intersection(PROTECTED) and target["ssh_ipv4"] in specific,
            "Reviewed replacement address absent from egress interface or old host detected")
    return iface

def validate_config(conf):
    text=conf.decode("ascii")
    lines=text.splitlines()
    require(lines[:2]==["# Nodekit AWG 3.1 TESTING. No peers; activation prohibited until E2E.","[Interface]"],
            "Unexpected baseline config")
    entries={}
    for line in lines[2:]:
        name,sep,value=line.partition(" = ")
        require(sep and name not in entries and value,"Malformed or duplicate config entry")
        entries[name]=value
    fixed={"ListenPort":"51821","MTU":"1280","Jc":"0","Jmin":"0","Jmax":"0",
           "S1":"16","S2":"16","S3":"16","S4":"16","H1":"1","H2":"2","H3":"3","H4":"4",
           "RandomTrailers":"on","DisableCookies":"off","Table":"off"}
    require(set(entries)==set(fixed)|{"Address","PrivateKey","HeaderProtectionKey"} and
            all(entries[k]==v for k,v in fixed.items()),"Unreviewed AWG parameter, hooks or peers")
    for k in ("PrivateKey","HeaderProtectionKey"):
        policy.canonical_key(entries[k])
    require(re.fullmatch(r"10\.73\.[0-9]{1,3}\.1/24",entries["Address"]), "Invalid AWG address")
    return entries

def verify_binaries(hashes, awg_bin):
    require(type(hashes) is dict and set(hashes)==policy.BINARIES,"No complete binary pin")
    safe_dir(awg_bin,private=False)
    for name,expected in hashes.items():
        p=awg_bin/name
        require(isinstance(expected,str) and policy.SHA.fullmatch(expected) and
                p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and
                not p.stat().st_mode&0o022 and p.stat().st_mode&stat.S_IXUSR and digest(p)==expected,
                "Unsafe or changed AWG executable")

def context(node, *, staged, runner=subprocess.run):
    """Read protected data, validate flags and compute exact public material."""
    require(policy.NODE.fullmatch(node.name),"Replacement node ID required")
    for path in (node.parent,node,node/"identity",node/"amneziawg"):
        protected_dir(path)
    target=read_json(node/"replacement-target.json",4096)
    trust=read_json(node/"replacement-trust.json",4096)
    require(target.get("node_id")==node.name,"Local path and target differ")
    manifest=read_json(node/"manifest.json")
    awg=read_json(node/"amneziawg/manifest.json")
    require(isinstance(manifest.get("roles"),list) and
            {"vpn","dns","sni-proxy","tunnel"}.issubset(set(manifest["roles"])) and
            awg.get("subscribers_enabled") is False,"Replacement roles or customer state differs")
    if staged:
        require(manifest.get("state")=="testing" and manifest.get("activation_enabled") is False and
                manifest.get("registration_enabled") is False and awg.get("state")=="staged" and
                awg.get("activation_enabled") is False and awg.get("peers_enabled") is False,
                "Only peerless staged replacement can export/activate")
    else:
        require(manifest.get("state")=="active" and manifest.get("activation_enabled") is True and
                manifest.get("registration_enabled") is True and awg.get("state")=="active" and
                awg.get("activation_enabled") is True and awg.get("peers_enabled") is True,
                "Only explicitly active unpublished AWG runtime admitted")
    conf=protected_read(node/"amneziawg/awg0.conf",100000)
    entries=validate_config(conf)
    node_pub=protected_read(node/"identity/node-public.spki",100)
    controller_pub=protected_read(node/"controller-access.spki",100)
    iface=observe_network(target,runner=runner)
    args=(target,trust,manifest,awg,conf,node_pub,controller_pub)
    material=policy.material(*args,egress_interface=iface)
    return args,entries,material


def verify_backend(args,entries,*,awg_bin=BIN,runner=subprocess.run):
    awg=args[3]
    verify_binaries(awg["source_binary_sha256"],awg_bin)
    # Never include a private key in command arguments or diagnostics.
    derived=runner([str(awg_bin/"awg"),"pubkey"],input=entries["PrivateKey"]+"\n",
                   check=True,capture_output=True,text=True,timeout=8).stdout.strip()
    require(derived==awg["server_public_key"],"AWG private/public key mismatch")


def admit_context(args,entries,material,approval,*,awg_bin=BIN,runner=subprocess.run):
    # The controller signature is validated BEFORE executing an AWG binary.
    result=policy.admit(approval,*args,egress_interface=material["egressInterface"])
    verify_backend(args,entries,awg_bin=awg_bin,runner=runner)
    return result|{"mode":"production","source_verified":True,
                   "approved_pool":approval["awgPool"],"approved_egress":approval["egressInterface"],
                   "approved_config_sha256":approval["configSha256"],
                   "approved_binary_hashes":approval["sourceBinarySha256"]}


def validate(node, *, awg_bin=BIN, runner=subprocess.run):
    args,entries,material=context(node,staged=False,runner=runner)
    approval=read_json(node/"amneziawg/replacement-approval.json",4096)
    return admit_context(args,entries,material,approval,awg_bin=awg_bin,runner=runner)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    a=p.parse_args()
    try:
        require(policy.NODE.fullmatch(a.node_id),"Invalid replacement ID")
        print(json.dumps(validate(STATE_ROOT/a.node_id),sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_RUNTIME_BLOCKED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

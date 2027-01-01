#!/usr/bin/env python3
"""Build the inactive private DNS runtime bundle and exact localhost units.
Source-only artifact: no host operations, no TLS keys or customer snapshots.
"""
import argparse,hashlib,json,os,re
from pathlib import Path
from clean_stage import validate_target,read_target
ROOT=Path(__file__).resolve().parents[2]
APP="/opt/mnebyvpn-nodekit/replacement-dns"
FILES=(
 "recovery/adminvps/clean_stage.py","recovery/adminvps/enrollment_stage.py",
 "recovery/adminvps/replacement_dns_catalog.py","recovery/adminvps/replacement_dns_snapshot.py",
 "recovery/adminvps/replacement_dns_private_runtime.py","recovery/adminvps/replacement_dns_meter_rpc.py",
 "recovery/adminvps/replacement_dns_entrypoint.py","nodekit/fi_enrollment_ssh.py",
 "nodekit/fi_public_enrollment_stage.py","nodekit/fi_dns_signed_grants.py","nodekit/fi_dns_highwater.py",
 "nodekit/fi_dns_metered_dot.py","nodekit/fi_dns_ssh_stage.py","nodekit/fi_dns_customer_policy.py","nodekit/fi_shared_routes.py",
 "scripts/mnebydns-shared-policy-sync.py"
)
def unit_sources(target):
    validate_target(target)
    node=target["node_id"]
    state="/var/lib/mnebyvpn-nodekit/"+node+"/dns-candidate"
    service="mneby-replacement-dns-"+node
    entry="/usr/bin/python3 "+APP+"/recovery/adminvps/replacement_dns_entrypoint.py --node-id "+node
    common=f"""NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths={state}
UMask=0077
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Environment=PYTHONPATH={APP}/nodekit:{APP}/recovery/adminvps
Restart=no
"""
    return {
      service+"-origin.service":f"""[Unit]
Description=Reviewed replacement private DNS origin {node}
[Service]
Type=simple
{common}ExecStartPre={entry} --check
ExecStart=/opt/coredns/coredns -conf {state}/Corefile
TimeoutStartSec=30
TimeoutStopSec=15
""",
      service+".service":f"""[Unit]
Description=Reviewed replacement per-user private DNS {node}
Requires={service}-origin.service
BindsTo={service}-origin.service
After={service}-origin.service
[Service]
Type=simple
{common}ExecStartPre={entry} --check
ExecStart={entry}
TimeoutStartSec=30
TimeoutStopSec=15
"""
    }
def build(target,output,root=ROOT):
    validate_target(target)
    if output.exists() or output.is_symlink():raise ValueError("Output must be new")
    output.mkdir(mode=0o700)
    artifacts={}
    for name in FILES:
        p=root/name
        if p.is_symlink() or not p.is_file() or not 1<=p.stat().st_size<=800000:raise ValueError("Missing reviewed runtime file")
        artifacts["runtime/"+name]=p.read_bytes()
    for name,unit in unit_sources(target).items():artifacts["units/"+name]=unit.encode("ascii")
    for name,raw in artifacts.items():
        p=output/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(0o600)
    manifest={"schemaVersion":1,"nodeId":target["node_id"],"privateOnly":True,"publicActivation":False,"files":{name:hashlib.sha256(raw).hexdigest() for name,raw in artifacts.items()}}
    p=output/"manifest.json";p.write_text(json.dumps(manifest,sort_keys=True,separators=(",",":"))+"\n");p.chmod(0o600)
    return manifest
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--target",required=True,type=Path);p.add_argument("--output",required=True,type=Path);a=p.parse_args()
    try:build(read_target(a.target),a.output);return 0
    except (OSError,ValueError,TypeError,KeyError):print("PRIVATE_DNS_BUNDLE_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

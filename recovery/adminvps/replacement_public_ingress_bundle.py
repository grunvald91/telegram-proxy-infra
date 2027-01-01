#!/usr/bin/env python3
"""Source-only ingress package and offline signed-plan renderer.
No VPS access, no certificate private key, no unit install or start.
"""
import argparse,hashlib,json,subprocess,time
from pathlib import Path
from clean_stage import read_target,no_duplicates,validate_target
from enrollment_stage import load_trust
from fi_public_enrollment_stage import protected_read
from replacement_public_ingress import verify_release,render,unit_sources
ROOT=Path(__file__).resolve().parents[2]
FILES=(
 "recovery/adminvps/clean_stage.py","recovery/adminvps/enrollment_stage.py","recovery/adminvps/replacement_dns_catalog.py",
 "recovery/adminvps/replacement_public_ingress.py","recovery/adminvps/replacement_public_ingress_check.py",
 "nodekit/fi_public_enrollment_stage.py","nodekit/fi_enrollment_ssh.py","nodekit/fi_dns_signed_grants.py",
 "nodekit/fi_shared_routes.py","scripts/mnebydns-shared-policy-sync.py"
)
def emit(output,files,target):
    if output.exists() or output.is_symlink():raise ValueError("New output directory required")
    output.mkdir(mode=0o700)
    for name,raw in files.items():
        p=output/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(0o600)
    m={"schemaVersion":1,"nodeId":target["node_id"],"installed":False,"started":False,"files":{k:hashlib.sha256(v).hexdigest() for k,v in files.items()}}
    p=output/"manifest.json";p.write_text(json.dumps(m,sort_keys=True,separators=(",",":"))+"\n");p.chmod(0o600);return m
def build(target,output):
    validate_target(target);files={}
    for name in FILES:
        p=ROOT/name
        if not p.is_file() or p.is_symlink() or not 1<=p.stat().st_size<=800000:raise ValueError("Invalid reviewed runtime file")
        files["runtime/"+name]=p.read_bytes()
    return emit(output,files,target)
def plan(target,trust,release,controller,expected,catalog,output):
    r=verify_release(target,trust,release,controller,expected,time.time())
    files=render(target,r,catalog)
    for name,unit in unit_sources(target,r).items():files["units/"+name]=unit.encode("ascii")
    return emit(output,files,target)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--mode",choices=("bundle","plan"),default="bundle");p.add_argument("--target",required=True,type=Path);p.add_argument("--output",required=True,type=Path)
    for k in ("trust","release","controller","catalog"):p.add_argument("--"+k,type=Path)
    p.add_argument("--expected-release-sha256");a=p.parse_args()
    try:
        target=read_target(a.target)
        if a.mode=="bundle":build(target,a.output)
        else:
            if not all((a.trust,a.release,a.controller,a.catalog,a.expected_release_sha256)):raise ValueError("Explicit independently reviewed pins required")
            read=lambda path,limit:json.loads(protected_read(path,limit),object_pairs_hook=no_duplicates)
            plan(target,load_trust(a.trust),read(a.release,4096),a.controller,a.expected_release_sha256,read(a.catalog,700000),a.output)
        return 0
    except Exception:print("REPLACEMENT_INGRESS_PLAN_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

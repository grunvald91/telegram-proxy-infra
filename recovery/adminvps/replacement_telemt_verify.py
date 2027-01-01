#!/usr/bin/env python3
"""Root preflight for a separately installed private Telemt candidate."""
import argparse,hashlib,json,os,re,tomllib
from pathlib import Path
from clean_stage import STATE_ROOT,no_duplicates
from fi_public_enrollment_stage import protected_dir,protected_read
from replacement_telemt_runtime import verify_release,validate_persistent_config,require
from replacement_telemt_smoke import validate_stage

def preflight(node_id,app):
    require(os.geteuid()==0 and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",node_id),"Wrong private Telemt node")
    node=STATE_ROOT/node_id;state=node/"telemt-private";protected_dir(node);protected_dir(state)
    def read(p,limit=4096):return json.loads(protected_read(p,limit),object_pairs_hook=no_duplicates)
    target=read(node/"replacement-target.json");trust=read(node/"replacement-trust.json")
    require(target["node_id"]==node_id and not (state/"private-telemt-disabled").exists() and not (state/"private-telemt-disabled").is_symlink(),"Private Telemt gate disabled")
    release=read(state/"release.json");descriptor=read(state/"transport.json")
    expected=protected_read(state/"release.sha256",65).decode().strip()
    verified=verify_release(target,trust,release,descriptor,node/"controller-access.spki",expected)
    binary_pin=protected_read(state/"binary.sha256",65).decode().strip()
    import subprocess
    binary=validate_stage(target,binary_pin,subprocess.run)
    p=app/"telemt";meta=p.lstat()
    require(not p.is_symlink() and p.is_file() and meta.st_uid==0 and not meta.st_mode&0o222 and meta.st_size==len(binary) and hashlib.sha256(p.read_bytes()).hexdigest()==binary_pin,"Private Telemt executable mismatch")
    seed=protected_read(state/"seed.toml",10000)
    auth=tomllib.loads(seed.decode())["server"]["api"]["auth_header"]
    require(isinstance(auth,str) and re.fullmatch(r"Bearer [a-f0-9]{64}",auth),"Invalid protected admin token")
    d=validate_persistent_config(seed,verified["tlsDomain"],auth.split()[1])
    require(set(d["access"]["users"])=={"smoke_disabled"},"Seed cannot contain real customers")
    return True
def main():
    p=argparse.ArgumentParser();p.add_argument("--node-id",required=True);a=p.parse_args()
    try:preflight(a.node_id,Path(__file__).resolve().parent);return 0
    except Exception:print("PRIVATE_TELEMT_PREFLIGHT_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

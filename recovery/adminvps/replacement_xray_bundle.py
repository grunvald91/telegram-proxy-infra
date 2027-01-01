#!/usr/bin/env python3
"""Source-only inactive replacement private Xray runtime bundle."""
import argparse,hashlib,json
from pathlib import Path
from clean_stage import read_target,validate_target
from replacement_xray_supervisor import unit_source
ROOT=Path(__file__).resolve().parents[2]
FILES={
 "clean_stage.py":"recovery/adminvps/clean_stage.py","enrollment_stage.py":"recovery/adminvps/enrollment_stage.py",
 "replacement_xray_runtime.py":"recovery/adminvps/replacement_xray_runtime.py","replacement_xray_supervisor.py":"recovery/adminvps/replacement_xray_supervisor.py",
 "fi_public_enrollment_stage.py":"nodekit/fi_public_enrollment_stage.py","fi_enrollment_ssh.py":"nodekit/fi_enrollment_ssh.py",
 "fi_dns_signed_grants.py":"nodekit/fi_dns_signed_grants.py","vpn_stage.py":"nodekit/vpn_stage.py"
}
def build(target,output,root=ROOT):
    validate_target(target)
    if output.exists() or output.is_symlink():raise ValueError("Output must be new")
    output.mkdir(mode=0o700)
    files={}
    for dest,src in FILES.items():
        path=root/src
        if not path.is_file() or path.is_symlink() or not 1<=path.stat().st_size<=800000:raise ValueError("Invalid reviewed source")
        files["runtime/"+dest]=path.read_bytes()
    files["units/mneby-replacement-xray-"+target["node_id"]+".service"]=unit_source(target["node_id"]).encode("ascii")
    for name,raw in files.items():
        path=output/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(0o600)
    manifest={"schemaVersion":1,"nodeId":target["node_id"],"privateOnly":True,"publicActivation":False,"files":{p:hashlib.sha256(raw).hexdigest() for p,raw in files.items()}}
    p=output/"manifest.json";p.write_text(json.dumps(manifest,sort_keys=True,separators=(",",":"))+"\n");p.chmod(0o600)
    return manifest
def main():
    p=argparse.ArgumentParser();p.add_argument("--target",required=True,type=Path);p.add_argument("--output",required=True,type=Path);a=p.parse_args()
    try:build(read_target(a.target),a.output);return 0
    except (OSError,ValueError,TypeError,KeyError):print("PRIVATE_XRAY_BUNDLE_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

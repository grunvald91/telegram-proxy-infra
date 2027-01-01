#!/usr/bin/env python3
"""Build inactive Telemt private runtime source bundle. No secrets, no binary
download, no systemd install, no connection to existing or new VPS.
"""
import argparse,hashlib,json
from pathlib import Path
from clean_stage import read_target,validate_target
from replacement_telemt_runtime import unit_source
ROOT=Path(__file__).resolve().parents[2]
FILES={
 "clean_stage.py":"recovery/adminvps/clean_stage.py","enrollment_stage.py":"recovery/adminvps/enrollment_stage.py",
 "replacement_telemt_smoke.py":"recovery/adminvps/replacement_telemt_smoke.py",
 "replacement_telemt_api_smoke.py":"recovery/adminvps/replacement_telemt_api_smoke.py",
 "replacement_telemt_runtime.py":"recovery/adminvps/replacement_telemt_runtime.py",
 "verify.py":"recovery/adminvps/replacement_telemt_verify.py","run.py":"recovery/adminvps/replacement_telemt_run.py",
 "fi_public_enrollment_stage.py":"nodekit/fi_public_enrollment_stage.py","fi_enrollment_ssh.py":"nodekit/fi_enrollment_ssh.py",
 "install_components.py":"nodekit/install_components.py","telemt_stage.py":"nodekit/telemt_stage.py","nodekit.py":"nodekit/nodekit.py"
}
def build(target,output,root=ROOT):
    validate_target(target)
    if output.exists() or output.is_symlink():raise ValueError("Output must be new")
    output.mkdir(mode=0o700)
    files={}
    for dest,src in FILES.items():
        p=root/src
        if not p.is_file() or p.is_symlink() or not 1<=p.stat().st_size<=800000:raise ValueError("Invalid source bundle")
        files["runtime/"+dest]=p.read_bytes()
    files["units/mneby-replacement-telemt-"+target["node_id"]+".service"]=unit_source(target["node_id"]).encode("ascii")
    for path,raw in files.items():
        p=output/path;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(0o600)
    manifest={"schemaVersion":1,"nodeId":target["node_id"],"privateOnly":True,"publicActivation":False,"files":{p:hashlib.sha256(raw).hexdigest() for p,raw in files.items()}}
    p=output/"manifest.json";p.write_text(json.dumps(manifest,sort_keys=True,separators=(",",":"))+"\n");p.chmod(0o600)
    return manifest
def main():
    p=argparse.ArgumentParser();p.add_argument("--target",required=True,type=Path);p.add_argument("--output",required=True,type=Path);a=p.parse_args()
    try:build(read_target(a.target),a.output);return 0
    except (ValueError,OSError,TypeError,KeyError):print("PRIVATE_TELEMT_BUNDLE_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

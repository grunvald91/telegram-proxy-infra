#!/usr/bin/env python3
"""Source-only inactive snapshot delivery bundle."""
import argparse,hashlib,json
from pathlib import Path
from clean_stage import read_target,validate_target
ROOT=Path(__file__).resolve().parents[2]
FILES={
 "clean_stage.py":"recovery/adminvps/clean_stage.py","enrollment_stage.py":"recovery/adminvps/enrollment_stage.py",
 "replacement_private_snapshot_delivery.py":"recovery/adminvps/replacement_private_snapshot_delivery.py",
 "replacement_dns_snapshot.py":"recovery/adminvps/replacement_dns_snapshot.py","replacement_xray_runtime.py":"recovery/adminvps/replacement_xray_runtime.py",
 "fi_dns_signed_grants.py":"nodekit/fi_dns_signed_grants.py","fi_dns_highwater.py":"nodekit/fi_dns_highwater.py",
 "fi_enrollment_ssh.py":"nodekit/fi_enrollment_ssh.py","fi_public_enrollment_stage.py":"nodekit/fi_public_enrollment_stage.py","vpn_stage.py":"nodekit/vpn_stage.py"
}
def build(target,output):
    validate_target(target)
    if output.exists() or output.is_symlink():raise ValueError("New output required")
    output.mkdir(mode=0o700);files={}
    for dest,src in FILES.items():
        source=ROOT/src
        if not source.is_file() or source.is_symlink() or not 1<=source.stat().st_size<=800000:raise ValueError("Invalid reviewed file")
        raw=source.read_bytes();p=output/dest;p.write_bytes(raw);p.chmod(0o600);files[dest]=hashlib.sha256(raw).hexdigest()
    m={"schemaVersion":1,"nodeId":target["node_id"],"privateOnly":True,"publicActivation":False,"files":files}
    p=output/"manifest.json";p.write_text(json.dumps(m,sort_keys=True,separators=(",",":"))+"\n");p.chmod(0o600);return m
def main():
    p=argparse.ArgumentParser();p.add_argument("--target",required=True,type=Path);p.add_argument("--output",required=True,type=Path);a=p.parse_args()
    try:build(read_target(a.target),a.output);return 0
    except (ValueError,OSError,TypeError,KeyError):print("SNAPSHOT_BUNDLE_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

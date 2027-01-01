#!/usr/bin/env python3
"""Hash and package exact GitHub installer sources; no host operations."""
import argparse,hashlib,json
from pathlib import Path
from replacement_dns_bundle import FILES as DNS_FILES
from replacement_telemt_bundle import FILES as TELEMT_FILES
from replacement_xray_bundle import FILES as XRAY_FILES
from replacement_private_snapshot_bundle import FILES as SNAPSHOT_FILES
from replacement_public_ingress_bundle import FILES as INGRESS_FILES
from replacement_private_forwarding_bundle import FILES as FORWARD_FILES
ROOT=Path(__file__).resolve().parents[2]
EXTRA={"recovery/adminvps/install_replacement_bundle.py","recovery/adminvps/replacement_dns_bundle.py","recovery/adminvps/replacement_telemt_bundle.py","recovery/adminvps/replacement_xray_bundle.py",
 "recovery/adminvps/replacement_private_snapshot_bundle.py","recovery/adminvps/replacement_public_ingress_bundle.py","recovery/adminvps/replacement_private_forwarding_bundle.py","recovery/adminvps/source-lock.json","recovery/adminvps/verify_sources.py"}
FILES=sorted(EXTRA|set(DNS_FILES)|set(TELEMT_FILES.values())|set(XRAY_FILES.values())|set(SNAPSHOT_FILES.values())|set(INGRESS_FILES)|set(FORWARD_FILES.values()))
def build(output):
    if output.exists() or output.is_symlink():raise ValueError("New installer output required")
    output.mkdir(mode=0o700);files={}
    for rel in FILES:
        p=ROOT/rel
        if p.is_symlink() or not p.is_file() or not 1<=p.stat().st_size<=1000000:raise ValueError("Invalid reviewed installer source")
        raw=p.read_bytes();dest=output/rel;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True);dest.write_bytes(raw);dest.chmod(0o600)
        files[rel]=hashlib.sha256(raw).hexdigest()
    m={"schemaVersion":1,"sourceOnly":True,"installed":False,"started":False,"files":files}
    p=output/"installer-manifest.json";p.write_text(json.dumps(m,sort_keys=True,separators=(",",":"))+"\n");p.chmod(0o600);return m
def main():
    p=argparse.ArgumentParser();p.add_argument("--output",required=True,type=Path);a=p.parse_args()
    try:build(a.output);return 0
    except Exception:print("INSTALLER_SOURCE_BUNDLE_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

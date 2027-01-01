#!/usr/bin/env python3
"""Verify public material exported from a newly pinned replacement (runner only)."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile

from clean_stage import read_target,no_duplicates
from enrollment_stage import load_trust,validate_trust
from fi_public_enrollment_stage import verified_spki
import replacement_awg_policy as policy

def read(path,limit):
    if path.is_symlink() or not path.is_file() or not 1<=path.stat().st_size<=limit:
        raise ValueError("Invalid public evidence file")
    return path.read_bytes()

def verify(target,trust,pkg,node):
    validate_trust(target,trust)
    verified_spki(node,trust["node_public_sha256"])
    if type(pkg) is not dict or set(pkg)!={"material","materialSha256","nodeSignature"}:
        raise ValueError("Unexpected material package")
    m=pkg["material"]
    sha=policy.material_digest(m)
    if (pkg["materialSha256"]!=sha or m["nodeId"]!=target["node_id"] or
        m["endpointHost"]!=target["stage_hostname"] or m["awgPool"]!=target["awg_pool"] or
        m["nodePublicSha256"]!=trust["node_public_sha256"] or
        m["controllerPublicSha256"]!=trust["controller_public_sha256"]):
        raise ValueError("Exported evidence differs from reviewed target")
    sig=pkg["nodeSignature"]
    if not isinstance(sig,str) or not policy.SIGNATURE.fullmatch(sig):
        raise ValueError("Invalid node attestation")
    signature=base64.urlsafe_b64decode(sig+"==")
    if len(signature)!=64 or base64.urlsafe_b64encode(signature).decode().rstrip("=")!=sig:
        raise ValueError("Noncanonical node attestation")
    with tempfile.TemporaryDirectory(prefix="material-export-") as d:
        root=Path(d)
        (root/"key").write_bytes(node);(root/"msg").write_bytes(policy.attestation_message(m))
        (root/"sig").write_bytes(signature)
        subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",str(root/"key"),
                        "-rawin","-in",str(root/"msg"),"-sigfile",str(root/"sig")],check=True,capture_output=True,timeout=8)
    return sha

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("target","trust","material","node-spki"):
        p.add_argument("--"+field,required=True,type=Path)
    a=p.parse_args()
    verify(read_target(a.target),load_trust(a.trust),
           json.loads(read(a.material,4096),object_pairs_hook=no_duplicates),read(a.node_spki,100))
    print("REPLACEMENT_PUBLIC_MATERIAL_VERIFIED=true")

if __name__=="__main__":main()

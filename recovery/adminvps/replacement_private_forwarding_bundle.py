#!/usr/bin/env python3
"""Source-only private forwarding runtime and reviewed client/server plan."""
import argparse,hashlib,json,time
from pathlib import Path
from fi_public_enrollment_stage import protected_read
from clean_stage import no_duplicates
from replacement_private_forwarding import verify_review,server_plan,message,sha
ROOT=Path(__file__).resolve().parents[2]
FILES={
 "replacement_private_forwarding.py":"recovery/adminvps/replacement_private_forwarding.py",
 "replacement_private_forwarding_run.py":"recovery/adminvps/replacement_private_forwarding_run.py",
 "clean_stage.py":"recovery/adminvps/clean_stage.py","fi_public_enrollment_stage.py":"nodekit/fi_public_enrollment_stage.py",
 "fi_enrollment_ssh.py":"nodekit/fi_enrollment_ssh.py","fi_dns_signed_grants.py":"nodekit/fi_dns_signed_grants.py"
}
def units(r):
    digest=sha(message(r));node=r["nodeId"];kind=r["kind"];state=f"/etc/mnebyvpn-replacement/forwarding/{kind}/{node}"
    runtime="/opt/mnebyvpn-nodekit/replacement-private-forwarding/replacement_private_forwarding_run.py"
    base=f"/usr/bin/python3 {runtime} --review {state}/review.json --descriptor {state}/descriptor.json --controller {state}/controller.der --review-sha256 {digest}"
    prefix="mneby-replacement-forward-"+kind+"-"+node
    common="""NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
UMask=0077
Environment=MNEBYVPN_REPLACEMENT_PRIVATE_FORWARDING=enabled
Restart=no
StandardOutput=null
StandardError=null
"""
    result={prefix+".service":f"""[Unit]
Description=Reviewed replacement private local forwarding {kind} {node}
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
{common}ReadWritePaths={Path(r["localSocketPath"]).parent}
ExecStart={base} --mode client --known-hosts {state}/known_hosts --identity {state}/identity
"""}
    if kind=="dns-meter":
        result[prefix+"-bridge.service"]=f"""[Unit]
Description=Reviewed replacement metering loopback bridge {node}
[Service]
Type=simple
{common}ExecStart={base} --mode meter-bridge
"""
    return result
def emit(output,files):
    if output.exists() or output.is_symlink():raise ValueError("New output required")
    output.mkdir(mode=0o700)
    for n,raw in files.items():
        p=output/n;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(0o600)
    m={"schemaVersion":1,"installed":False,"started":False,"files":{n:hashlib.sha256(v).hexdigest() for n,v in files.items()}}
    p=output/"manifest.json";p.write_text(json.dumps(m,sort_keys=True,separators=(",",":"))+"\n");p.chmod(0o600);return m
def build(output):
    files={}
    for name,rel in FILES.items():
        p=ROOT/rel
        if not p.is_file() or p.is_symlink() or not 1<=p.stat().st_size<=800000:raise ValueError("Invalid reviewed source")
        files["runtime/"+name]=p.read_bytes()
    return emit(output,files)
def plan(review,descriptor,controller,expected,output):
    r=verify_review(review,descriptor,controller,expected,time.time())
    srv=server_plan(r);files={"server/authorized_keys":srv["authorized_keys"].encode("ascii"),"server/sshd_config":srv["sshd_config"].encode("ascii")}
    for n,u in units(r).items():files["units/"+n]=u.encode("ascii")
    return emit(output,files)
def main():
    p=argparse.ArgumentParser();p.add_argument("--mode",choices=("bundle","plan"),default="bundle");p.add_argument("--output",required=True,type=Path)
    for k in ("review","descriptor","controller"):p.add_argument("--"+k,type=Path)
    p.add_argument("--expected-review-sha256");a=p.parse_args()
    try:
        if a.mode=="bundle":build(a.output)
        else:
            if not all((a.review,a.descriptor,a.controller,a.expected_review_sha256)):raise ValueError("Explicit signed review required")
            read=lambda p:json.loads(protected_read(p,10000),object_pairs_hook=no_duplicates)
            plan(read(a.review),read(a.descriptor),a.controller,a.expected_review_sha256,a.output)
        return 0
    except Exception:print("PRIVATE_FORWARDING_PLAN_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

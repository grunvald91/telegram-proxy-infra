#!/usr/bin/env python3
"""Separate, signed, reviewed replacement customer-delivery forced channel.
No customer publication, no reuse of the synthetic SSH identity.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from clean_stage import STATE_ROOT,no_duplicates,read_target,SHA
from enrollment_stage import load_trust
from fi_public_enrollment_stage import protected_read,protected_dir,write_once,parse_ssh_pub,authorized_key
import replacement_awg_policy as policy
import replacement_awg_runtime as runtime
import replacement_awg_delivery as synthetic
import replacement_awg_service as service
import awg_peer_grants as common

APP=Path("/opt/mnebyvpn-nodekit/replacement-runtime")
MAX=8192
PREFLIGHT=b"MNEBYVPN_REPLACEMENT_AWG_CUSTOMER_PREFLIGHT_V1\n"
FIELDS={"schemaVersion","nodeId","endpointHost","endpointPort","awgPool","nodePublicSha256",
 "controllerPublicSha256","runtimeApprovalSha256","externalE2eProofSha256","productionSshPublic",
 "productionSshSha256","releaseRevision","maxLeaseSeconds","customerDeliveryApproved","subscriberPublicationAllowed","signature"}
REVIEW={"schema_version","node_id","stage_hostname","release_sha256","external_e2e_proof_sha256",
 "approved_for_customer_delivery","subscriber_publication_allowed"}

class CustomerDeliveryError(ValueError):pass
def require(ok,msg="Replacement customer delivery blocked"):
    if not ok:raise CustomerDeliveryError(msg)
def sha(v):return hashlib.sha256(v).hexdigest()
def canonical(v):return json.dumps(v,separators=(",",":"),ensure_ascii=True).encode("ascii")
def sigbytes(v):
    require(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",v))
    b=base64.urlsafe_b64decode(v+"==")
    require(len(b)==64 and base64.urlsafe_b64encode(b).decode().rstrip("=")==v)
    return b
def message(r):
    require(type(r) is dict and set(r)==FIELDS and type(r["schemaVersion"]) is int and r["schemaVersion"]==1 and
        isinstance(r["nodeId"],str) and policy.NODE.fullmatch(r["nodeId"]) and
        r["endpointHost"]==r["nodeId"]+".mnebyvpn.site" and r["endpointPort"]==51821 and
        type(r["releaseRevision"]) is int and 1<=r["releaseRevision"]<=1000000000 and
        r["maxLeaseSeconds"]==604800 and r["customerDeliveryApproved"] is True and r["subscriberPublicationAllowed"] is False)
    policy.pool(r["awgPool"])
    for k in ("nodePublicSha256","controllerPublicSha256","runtimeApprovalSha256","externalE2eProofSha256","productionSshSha256"):
        require(isinstance(r[k],str) and SHA.fullmatch(r[k]))
    require(r["nodePublicSha256"]!=r["controllerPublicSha256"])
    key=parse_ssh_pub(r["productionSshPublic"].encode("ascii"))
    require(r["productionSshPublic"]=="ssh-ed25519 "+key and sha(base64.b64decode(key,validate=True))==r["productionSshSha256"])
    sigbytes(r["signature"])
    return canonical(["MNEBYVPN_REPLACEMENT_AWG_CUSTOMER_DELIVERY_V1",1,r["nodeId"],r["endpointHost"],r["endpointPort"],r["awgPool"],
      r["nodePublicSha256"],r["controllerPublicSha256"],r["runtimeApprovalSha256"],r["externalE2eProofSha256"],
      r["productionSshSha256"],r["releaseRevision"],r["maxLeaseSeconds"],True,False])
def verify_bytes(public,body,signature,runner=subprocess.run):
    require(len(public)==44 and public.startswith(bytes.fromhex("302a300506032b6570032100")))
    with tempfile.TemporaryDirectory(prefix="mneby-customer-release-") as d:
        p=Path(d)
        (p/"key").write_bytes(public);(p/"message").write_bytes(body);(p/"signature").write_bytes(sigbytes(signature))
        ans=runner(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-inkey",str(p/"key"),"-keyform","DER",
            "-rawin","-in",str(p/"message"),"-sigfile",str(p/"signature")],capture_output=True,timeout=8)
        require(ans.returncode==0,"Signed customer release/frame invalid")
def check_release(target,trust,synthetic_review,review,r,approval,node_public,controller_public,*,runner=subprocess.run):
    synthetic.binding(target,trust,synthetic_review)
    require(type(review) is dict and set(review)==REVIEW and review["schema_version"]==1 and
        review["node_id"]==target["node_id"] and review["stage_hostname"]==target["stage_hostname"] and
        review["approved_for_customer_delivery"] is True and review["subscriber_publication_allowed"] is False)
    body=message(r)
    raw=base64.b64decode(r["productionSshPublic"].split()[1],validate=True)
    require(sha(body)==review["release_sha256"] and r["externalE2eProofSha256"]==review["external_e2e_proof_sha256"] and
        r["nodeId"]==target["node_id"] and r["endpointHost"]==target["stage_hostname"] and r["awgPool"]==target["awg_pool"] and
        r["nodePublicSha256"]==sha(node_public)==trust["node_public_sha256"] and
        r["controllerPublicSha256"]==sha(controller_public)==trust["controller_public_sha256"] and
        r["runtimeApprovalSha256"]==sha(policy.message(approval)) and
        r["productionSshSha256"] not in (trust["enrollment_ssh_sha256"],synthetic_review["delivery_ssh_sha256"]) and
        raw[-32:] not in (node_public[-32:],controller_public[-32:]),"Customer release does not match independently reviewed identity/proof")
    verify_bytes(controller_public,body,r["signature"],runner)
    return r["productionSshPublic"].split()[1]
def context(node,review,r,*,runner=subprocess.run):
    target=runtime.read_json(node/"replacement-target.json",4096)
    trust=runtime.read_json(node/"replacement-trust.json",4096)
    sm=runtime.read_json(node/"replacement-delivery.json",4096)
    lease=synthetic.verify_runtime(node,runner=runner)
    approval=runtime.read_json(node/"amneziawg/replacement-approval.json",4096)
    node_pub=protected_read(node/"identity/node-public.spki",100)
    controller_pub=protected_read(node/"controller-access.spki",100)
    key=check_release(target,trust,sm,review,r,approval,node_pub,controller_pub,runner=runner)
    return lease,sm,controller_pub,key
def stage(node,target,trust,review,r,*,ssh_dir=Path("/root/.ssh"),install,runner=subprocess.run):
    require(runtime.read_json(node/"replacement-target.json",4096)==target and
        runtime.read_json(node/"replacement-trust.json",4096)==trust)
    _,_,_,key=context(node,review,r,runner=runner)
    protected_dir(node)
    for name,data in (("replacement-customer-review.json",review),("replacement-customer-release.json",r)):
        write_once(node/name,(json.dumps(data,sort_keys=True,separators=(",",":"))+"\n").encode(),install=install)
    line=(f'restrict,command="/usr/bin/python3 {APP}/replacement_awg_customer_delivery.py --node-id {node.name} --mode serve" '
          f'ssh-ed25519 {key} nodekit-{node.name}-customer-awg\n').encode("ascii")
    authorized_key(ssh_dir,line,key,install=install)
    return {"node_id":node.name,"customer_delivery_staged":True,"published":False}
def frame_message(r,command):
    return canonical(["MNEBYVPN_REPLACEMENT_AWG_CUSTOMER_FRAME_V1",sha(message(r)),r["releaseRevision"],sha(common.signed_message(command))])
def handle(node,data,*,run=Path("/run"),now=None,runner=subprocess.run):
    r=runtime.read_json(node/"replacement-customer-release.json",4096)
    review=runtime.read_json(node/"replacement-customer-review.json",4096)
    lease,sm,public,_=context(node,review,r,runner=runner)
    if data==PREFLIGHT:
        return {"node_id":node.name,"customer_delivery_channel":True,"release_sha256":sha(message(r)),
          "release_revision":r["releaseRevision"],"active":True,"published":False}
    require(isinstance(data,bytes) and 0<len(data)<=MAX and data.endswith(b"\n") and data.count(b"\n")==1)
    frame=json.loads(data,object_pairs_hook=no_duplicates)
    require(type(frame) is dict and set(frame)=={"schemaVersion","releaseSha256","releaseRevision","command","frameSignature"} and
      frame["schemaVersion"]==1 and frame["releaseSha256"]==sha(message(r)) and frame["releaseRevision"]==r["releaseRevision"])
    cmd=frame["command"];now=time.time() if now is None else now
    lease.check_command(cmd,now)
    require(cmd["entitlementId"]!=sm["synthetic_entitlement_id"] and sha(base64.b64decode(cmd["peerPublicKey"],validate=True))!=sm["synthetic_peer_sha256"] and
      cmd["clientIpv4"]!=str(lease.network.network_address+253),"Synthetic identity cannot enter customer delivery")
    verify_bytes(public,frame_message(r,cmd),frame["frameSignature"],runner)
    # Root can close grant admission locally without preventing a signed revoke.
    if cmd["op"]=="grant":
        require(not (node/"replacement-customer-disabled").exists() and not (node/"replacement-customer-disabled").is_symlink(),"Customer grants disabled locally")
    with tempfile.TemporaryDirectory(prefix="replacement-awg-customer-",dir=run) as temp:
        path=Path(temp)/"command.json"
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(canonical(cmd)+b"\n")
        result=service.apply(node,path,runner=runner)
    receipt=result.get("node_receipt")
    require(result.get("applied") is True and result.get("published") is False and result.get("node_id")==node.name and
        isinstance(receipt,dict) and all(receipt.get(k)==cmd[k] for k in ("nodeId","op","entitlementId","revision")) and
        receipt.get("commandSha256")==sha(common.signed_message(cmd)),"Signed customer receipt absent or mismatched")
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-id",required=True)
    p.add_argument("--mode",required=True,choices=("stage","check","serve"))
    for field in ("target","trust","review","release"):p.add_argument("--"+field,type=Path)
    a=p.parse_args()
    try:
        require(os.geteuid()==0 and policy.NODE.fullmatch(a.node_id))
        node=STATE_ROOT/a.node_id
        if a.mode=="serve":
            require(all(x is None for x in (a.target,a.trust,a.review,a.release)) and os.environ.get("SSH_ORIGINAL_COMMAND")=="false")
            result=handle(node,sys.stdin.buffer.read(MAX+1))
        else:
            require(all((a.target,a.trust,a.review,a.release)) and os.environ.get("MNEBYVPN_REPLACEMENT_CUSTOMER_DELIVERY")=="enabled")
            result=stage(node,read_target(a.target),load_trust(a.trust),runtime.read_json(a.review,4096),
              runtime.read_json(a.release,4096),install=a.mode=="stage")
        print(json.dumps(result,separators=(",",":"),sort_keys=True));return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_AWG_CUSTOMER_DELIVERY_DENIED=true",file=sys.stderr);return 2

if __name__=="__main__":raise SystemExit(main())

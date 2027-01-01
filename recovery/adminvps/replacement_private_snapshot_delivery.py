#!/usr/bin/env python3
"""Restricted new-node DNS/Xray signed snapshot delivery, no public activation."""
import argparse,base64,datetime as dt,hashlib,json,os,re,sys,subprocess,time
from pathlib import Path
from clean_stage import STATE_ROOT,read_target,no_duplicates,validate_target
from enrollment_stage import validate_trust,load_trust
from fi_public_enrollment_stage import protected_read,protected_dir,parse_ssh_pub,write_once,authorized_key
from fi_enrollment_ssh import private_file,openssl_sign
from fi_dns_highwater import Highwater
from fi_dns_signed_grants import message as dns_message
import replacement_dns_snapshot as dns
import replacement_xray_runtime as xray
APP=Path("/opt/mnebyvpn-nodekit/replacement-snapshot-delivery")
MAX=710000
FIELDS={"schemaVersion","nodeId","stageHostname","sshPublic","sshSha256","allowedKinds","approvedForPrivateSnapshotDelivery","subscriberPublicationAllowed"}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def sha(x):return hashlib.sha256(x).hexdigest()
def compact(x):return json.dumps(x,separators=(",",":"),ensure_ascii=True).encode("ascii")
def read(p,limit=4096):return json.loads(protected_read(p,limit),object_pairs_hook=no_duplicates)
def binding(target,trust,record):
    ctl,enrollment=validate_trust(target,trust)
    require(type(record) is dict and set(record)==FIELDS and type(record["schemaVersion"]) is int and record["schemaVersion"]==1 and record["nodeId"]==target["node_id"] and record["stageHostname"]==target["stage_hostname"] and
        record["allowedKinds"]==["dns","xray"] and record["approvedForPrivateSnapshotDelivery"] is True and record["subscriberPublicationAllowed"] is False and
        isinstance(record["sshPublic"],str) and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}",record["sshPublic"]),"Invalid snapshot delivery review")
    parsed=parse_ssh_pub(record["sshPublic"].encode("ascii"));raw=base64.b64decode(parsed,validate=True)
    require(sha(raw)==record["sshSha256"] and parsed!=enrollment and raw[-32:]!=ctl[-32:] and sha(bytes.fromhex("302a300506032b6570032100")+raw[-32:])!=trust["node_public_sha256"],"Snapshot delivery reuses identity")
    return parsed
def separate(node,key):
    for filename,field in (("replacement-delivery.json","delivery_ssh_sha256"),("replacement-customer-release.json","productionSshSha256")):
        p=node/filename
        if p.exists() or p.is_symlink():require(read(p)[field]!=key,"Snapshot key reuses AWG transport")
def stage(node,target,trust,record,*,install,ssh_dir=Path("/root/.ssh")):
    parsed=binding(target,trust,record);protected_dir(node)
    require(node.name==target["node_id"] and read(node/"replacement-target.json")==target and read(node/"replacement-trust.json")==trust,"Snapshot destination trust mismatch")
    separate(node,record["sshSha256"])
    write_once(node/"replacement-snapshot-delivery.json",compact(record)+b"\n",install=install)
    line=(f'restrict,command="/usr/bin/python3 {APP}/replacement_private_snapshot_delivery.py --node-id {node.name} --mode serve" ssh-ed25519 {parsed} nodekit-{node.name}-snapshot-delivery\n').encode("ascii")
    authorized_key(ssh_dir,line,parsed,install=install)
    return {"nodeId":node.name,"snapshotDeliveryReady":True,"publicActivation":False}
def receipt_message(r):
    return compact(["MNEBYVPN_REPLACEMENT_PRIVATE_SNAPSHOT_RECEIPT_V1",1,r["nodeId"],r["kind"],r["privateReleaseSha256"],r["revision"],r["snapshotSha256"],r["appliedAt"]])
def handle(node,raw,*,now=None):
    require(isinstance(raw,bytes) and 1<=len(raw)<=MAX and raw.endswith(b"\n") and raw.count(b"\n")==1,"One bounded snapshot frame")
    frame=json.loads(raw,object_pairs_hook=no_duplicates)
    target=read(node/"replacement-target.json");trust=read(node/"replacement-trust.json");record=read(node/"replacement-snapshot-delivery.json")
    binding(target,trust,record);separate(node,record["sshSha256"])
    require(node.name==target["node_id"] and type(frame) is dict and set(frame)=={"schemaVersion","nodeId","kind","privateReleaseSha256","snapshot"} and type(frame["schemaVersion"]) is int and frame["schemaVersion"]==1 and frame["nodeId"]==node.name and frame["kind"] in record["allowedKinds"],"Invalid snapshot delivery frame")
    kind=frame["kind"];work=node/("dns-candidate" if kind=="dns" else "xray-private");protected_dir(work)
    controller=node/"controller-access.spki";expected=protected_read(work/"release.sha256",65).decode().strip()
    require(frame["privateReleaseSha256"]==expected and not (work/("private-"+kind+"-disabled")).exists() and not (work/("private-"+kind+"-disabled")).is_symlink(),"Snapshot release disabled or changed")
    release=read(work/"private-release.json")
    current=time.time() if now is None else now
    snapshot_raw=compact(frame["snapshot"])
    if kind=="dns":
        dns.verify_release(target,trust,release,controller,expected)
        verified=dns.verified_snapshot(target,trust,snapshot_raw,controller,current)
        Highwater(work/"snapshot-highwater.json").observe(verified)
        dns.atomic_snapshot(work/"snapshot.json",snapshot_raw)
        transcript=dns_message(verified)
    else:
        manifest=read(node/"vpn/vpn-stage-manifest.json",10000);template=protected_read(node/"vpn/xray-config.json",100000)
        material=xray.material_digest(target,manifest,template)
        xray.verify_release(target,trust,release,controller,expected,material)
        verified=xray.verified_snapshot(target,trust,expected,controller,snapshot_raw,current)
        xray.observe(work/"highwater.json",verified)
        xray.atomic_json(work/"snapshot.json",verified)
        transcript=xray.snapshot_message(verified)
    result={"schemaVersion":1,"nodeId":node.name,"kind":kind,"privateReleaseSha256":expected,"revision":verified["revision"],"snapshotSha256":sha(transcript),"appliedAt":dt.datetime.fromtimestamp(current,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")}
    key=node/"identity/node-private.pk8";private_file(key)
    result["signature"]=base64.urlsafe_b64encode(openssl_sign(key,receipt_message(result))).decode().rstrip("=")
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--node-id",required=True);p.add_argument("--mode",choices=("plan","stage","check","serve"),required=True)
    for k in ("target","trust","review"):p.add_argument("--"+k,type=Path)
    a=p.parse_args()
    try:
        require(os.geteuid()==0 and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",a.node_id),"Root new-node identity required")
        node=STATE_ROOT/a.node_id
        if a.mode=="serve":
            require(os.environ.get("SSH_ORIGINAL_COMMAND")=="false" and a.target is None and a.trust is None and a.review is None,"Forced command required")
            result=handle(node,sys.stdin.buffer.read(MAX+1))
        else:
            require(all((a.target,a.trust,a.review)),"Explicit review required")
            t=read_target(a.target);u=load_trust(a.trust);r=read(a.review)
            require(t["node_id"]==a.node_id,"Different target")
            if a.mode=="plan":binding(t,u,r);result={"nodeId":node.name,"reviewValid":True,"publicActivation":False}
            else:
                require(os.environ.get("MNEBYVPN_REPLACEMENT_SNAPSHOT_DELIVERY")=="enabled","Explicit private delivery stage required")
                result=stage(node,t,u,r,install=a.mode=="stage")
        print(json.dumps(result,sort_keys=True,separators=(",",":")));return 0
    except Exception:print("REPLACEMENT_PRIVATE_SNAPSHOT_DELIVERY_BLOCKED=true",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())

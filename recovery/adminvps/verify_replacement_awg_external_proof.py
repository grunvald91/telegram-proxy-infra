#!/usr/bin/env python3
"""Verify signed synthetic lease receipts and independently signed external
AWG probe. No DB pool update, no network requests or customer publication.
"""
import argparse,hashlib,json,re,time
from pathlib import Path
from clean_stage import read_target,no_duplicates
from enrollment_stage import validate_trust
from fi_public_enrollment_stage import protected_read
from fi_enrollment_ssh import openssl_verify
from fi_awg_production_policy import canonical_key
from awg_peer_grants import CMD_FIELDS,signed_message,utc_seconds
from replacement_awg_grants import LeasePolicy
from replacement_awg_synthetic_profile import signature,response_message
from replacement_awg_external_client import probe_message
from replacement_awg_delivery import binding
import replacement_awg_policy as policy
def require(ok,msg):
    if not ok:raise ValueError(msg)
def compact(x):return json.dumps(x,separators=(",",":"),ensure_ascii=True).encode("ascii")
def sha(x):return hashlib.sha256(x).hexdigest()
def read(p):return json.loads(protected_read(p,20000),object_pairs_hook=no_duplicates)
def receipt_message(r):
    return compact(["MNEBYVPN_AWG_APPLIED_V1",r["nodeId"],r["op"],r["entitlementId"],r["revision"],r["commandSha256"],r["appliedAt"],r["nonce"]])
def evidence(evt,op,target,delivery,address,node_key,controller_key):
    require(type(evt) is dict and set(evt)=={"command","receipt"},"Invalid external proof evidence")
    c=evt["command"];r=evt["receipt"]
    require(type(c) is dict and set(c)==CMD_FIELDS and c["op"]==op and c["entitlementId"]==delivery["synthetic_entitlement_id"] and c["clientIpv4"]==address and
        sha(canonical_key(c["peerPublicKey"]))==delivery["synthetic_peer_sha256"],"Non-synthetic evidence")
    issued=utc_seconds(c["issuedAt"]);LeasePolicy(target["node_id"],{"node_id":target["node_id"],"production_approval":"signed","mode":"production","source_verified":True,"customer_release":False,"approved_pool":target["awg_pool"]}).check_command(c,issued)
    if op=="grant":require(0<utc_seconds(c["expiresAt"])-issued<=120,"Synthetic lease too long")
    openssl_verify(controller_key,signature(c["signature"]),signed_message(c))
    require(type(r) is dict and set(r)=={"nodeId","op","entitlementId","revision","commandSha256","appliedAt","nonce","signature"} and
        all(r[k]==c[k] for k in ("nodeId","op","entitlementId","revision")) and r["commandSha256"]==sha(signed_message(c)) and
        isinstance(r["nonce"],str) and re.fullmatch(r"[a-f0-9]{64}",r["nonce"]) and issued-15<=utc_seconds(r["appliedAt"])<=issued+45,"Unbound signed receipt")
    openssl_verify(node_key,signature(r["signature"]),receipt_message(r))
    return c,r
def verify(target,trust,delivery,approval,profile,grant,revoke,probe,node_key,controller_key,runner_key,runner_pin,*,now):
    binding(target,trust,delivery);validate_trust(target,trust)
    np=protected_read(node_key,100);cp=protected_read(controller_key,100);runner=protected_read(runner_key,100)
    require(sha(runner)==runner_pin and len(runner)==44 and runner.startswith(bytes.fromhex("302a300506032b6570032100")) and runner not in (np,cp),"Independent runner key required")
    policy.verify(approval,np,cp)
    require(approval["nodeId"]==target["node_id"] and approval["endpointHost"]==target["stage_hostname"] and approval["awgPool"]==target["awg_pool"] and
      approval["nodePublicSha256"]==trust["node_public_sha256"] and approval["controllerPublicSha256"]==trust["controller_public_sha256"],"Runtime approval mismatch")
    runtime_sha=sha(policy.message(approval));address=str(policy.pool(target["awg_pool"]).network_address+253)
    require(profile["nodeId"]==target["node_id"] and profile["clientIpv4"]==address and profile["entitlementId"]==delivery["synthetic_entitlement_id"] and profile["peerSha256"]==delivery["synthetic_peer_sha256"] and
        profile["hostname"]==target["stage_hostname"] and profile["port"]==51821 and profile["runtimeApprovalSha256"]==runtime_sha and sha(canonical_key(profile["serverPublicKey"]))==approval["serverPublicKeySha256"],"Synthetic profile mismatch")
    openssl_verify(node_key,signature(profile["signature"]),response_message(profile))
    g,gr=evidence(grant,"grant",target,delivery,address,node_key,controller_key);r,rr=evidence(revoke,"revoke",target,delivery,address,node_key,controller_key)
    require(r["revision"]==g["revision"]+1 and r["peerPublicKey"]==g["peerPublicKey"] and r["nonce"]!=g["nonce"],"Revoke not exact synthetic successor")
    require(type(probe) is dict and set(probe)=={"nodeId","runtimeApprovalSha256","profileSha256","startedAt","completedAt","handshake","encryptedBytes","ping","https","egressIp","customerPublication","signature"} and
        probe["nodeId"]==target["node_id"] and probe["runtimeApprovalSha256"]==runtime_sha and probe["profileSha256"]==sha(response_message(profile)) and
        all(probe[k] is True for k in ("handshake","encryptedBytes","ping","https")) and probe["customerPublication"] is False and probe["egressIp"]==target["ssh_ipv4"],"External probe identity mismatch")
    starts=utc_seconds(probe["startedAt"]);ends=utc_seconds(probe["completedAt"])
    require(utc_seconds(gr["appliedAt"])-2<=starts<=ends<=utc_seconds(g["expiresAt"]) and ends-starts<=90 and ends<=utc_seconds(r["issuedAt"])+2 and
        utc_seconds(rr["appliedAt"])<=now+15 and 0<=now-ends<=900,"External proof stale or outside signed synthetic lease")
    openssl_verify(runner_key,signature(probe["signature"]),probe_message(probe))
    transcript=compact(["MNEBYVPN_REPLACEMENT_AWG_EXTERNAL_PROOF_V1",1,target["node_id"],runtime_sha,sha(response_message(profile)),sha(signed_message(g)),sha(receipt_message(gr)),
      sha(signed_message(r)),sha(receipt_message(rr)),sha(probe_message(probe)),runner_pin])
    return {"nodeId":target["node_id"],"externalE2eProofSha256":sha(transcript),"runtimeApprovalSha256":runtime_sha,"signedGrant":True,"signedRevoke":True,"signedIndependentProbe":True,"customerPublication":False,"poolUpdated":False}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("target","trust","delivery","approval","profile","grant","revoke","probe","node-key","controller-key","runner-key"):p.add_argument("--"+k,required=True,type=Path)
    p.add_argument("--runner-pin",required=True);a=p.parse_args()
    try:print(json.dumps(verify(read_target(a.target),read(a.trust),read(a.delivery),read(a.approval),read(a.profile),read(a.grant),read(a.revoke),read(a.probe),a.node_key,a.controller_key,a.runner_key,a.runner_pin,now=time.time()),sort_keys=True));return 0
    except Exception:print("REPLACEMENT_EXTERNAL_PROOF_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

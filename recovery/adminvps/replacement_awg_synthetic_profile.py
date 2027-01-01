"""Signed synthetic-only replacement client material over restricted SSH.
Header protection key is a protected runtime secret, not a public artifact.
Never return a server private key, customer grant or configuration.
"""
import base64,hashlib,json,re,time
from fi_enrollment_ssh import openssl_sign,openssl_verify,private_file
from fi_awg_production_policy import canonical_key
from awg_peer_grants import utc_seconds
from clean_stage import no_duplicates
import replacement_awg_runtime as runtime
import replacement_awg_policy as policy
REQ={"schemaVersion","nodeId","entitlementId","peerSha256","issuedAt","nonce","signature"}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def compact(x):return json.dumps(x,separators=(",",":"),ensure_ascii=True).encode("ascii")
def digest(x):return hashlib.sha256(x).hexdigest()
def request_message(r):
    return compact(["MNEBYVPN_REPLACEMENT_AWG_SYNTHETIC_PROFILE_REQUEST_V1",1,r["nodeId"],r["entitlementId"],r["peerSha256"],r["issuedAt"],r["nonce"]])
def response_message(m):
    return compact(["MNEBYVPN_REPLACEMENT_AWG_SYNTHETIC_PROFILE_V1",1,m["nodeId"],m["requestSha256"],m["entitlementId"],m["peerSha256"],m["clientIpv4"],m["hostname"],m["port"],m["serverPublicKey"],m["headerKey"],m["runtimeApprovalSha256"]])
def signature(raw):
    require(isinstance(raw,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",raw),"Missing synthetic profile signature")
    b=base64.urlsafe_b64decode(raw+"==")
    require(len(b)==64 and base64.urlsafe_b64encode(b).decode().rstrip("=")==raw,"Noncanonical profile signature")
    return b
def export(node,request,target,trust,record,active_policy,*,now=None,runner=None,verify=openssl_verify,sign=openssl_sign):
    require(type(request) is dict and set(request)==REQ and type(request["schemaVersion"]) is int and request["schemaVersion"]==1 and
        request["nodeId"]==node.name and request["entitlementId"]==record["synthetic_entitlement_id"] and request["peerSha256"]==record["synthetic_peer_sha256"] and
        isinstance(request["nonce"],str) and re.fullmatch(r"[a-f0-9]{64}",request["nonce"]) and request["nonce"]!="0"*64,"Profile request outside synthetic binding")
    when=time.time() if now is None else now
    require(abs(utc_seconds(request["issuedAt"])-when)<=15,"Stale profile request")
    controller=node/"controller-access.spki"
    verify(controller,signature(request["signature"]),request_message(request))
    args,entries,material=runtime.context(node,staged=False,**({"runner":runner} if runner else {}))
    approval=runtime.read_json(node/"amneziawg/replacement-approval.json",4096)
    runtime.admit_context(args,entries,material,approval,**({"runner":runner} if runner else {}))
    require(args[0]==target and args[1]==trust,"Runtime identity changed")
    server=args[3]["server_public_key"];header=entries["HeaderProtectionKey"]
    canonical_key(server);canonical_key(header)
    data={"schemaVersion":1,"nodeId":node.name,"requestSha256":digest(request_message(request)),"entitlementId":request["entitlementId"],"peerSha256":request["peerSha256"],
      "clientIpv4":str(active_policy.network.network_address+253),"hostname":target["stage_hostname"],"port":51821,"serverPublicKey":server,"headerKey":header,
      "runtimeApprovalSha256":digest(policy.message(approval))}
    private=node/"identity/node-private.pk8";private_file(private)
    proof=sign(private,response_message(data));require(len(proof)==64,"Invalid node signature")
    return data|{"signature":base64.urlsafe_b64encode(proof).decode().rstrip("=")}

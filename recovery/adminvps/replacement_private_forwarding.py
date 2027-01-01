#!/usr/bin/env python3
"""Dedicated local-only SSH tunnel review and exact client/server plan.

No SSH client execution, user creation, sshd change or service install in
plan mode. A separate root-owned signed review is required for live run.
"""
import argparse,base64,datetime as dt,hashlib,ipaddress,json,os,re,subprocess,tempfile
from pathlib import Path
from clean_stage import PROTECTED,no_duplicates
from fi_public_enrollment_stage import protected_read,parse_ssh_pub
from fi_enrollment_ssh import openssl_verify
from fi_dns_signed_grants import utc_seconds
FIELDS={"schemaVersion","kind","nodeId","sshHost","sshIpv4","sshHostKeySha256","sshUser","forwardingSshPublic","forwardingSshSha256","localSocketPath","remotePort","descriptorSha256","controllerPublicSha256","issuedAt","expiresAt","approvedPrivateForwarding","subscriberPublicationAllowed","signature"}
SHA=re.compile(r"[a-f0-9]{64}\Z")
NODE=re.compile(r"rebuild-(fi|de)-[a-z0-9]{4,16}\Z")
def require(ok,msg):
    if not ok:raise ValueError(msg)
def compact(x):return json.dumps(x,separators=(",",":"),ensure_ascii=True).encode("ascii")
def sha(x):return hashlib.sha256(x).hexdigest()
def dedicated_user(kind,node):
    require(kind in ("dns-meter","telemt-admin") and isinstance(node,str) and NODE.fullmatch(node),"Invalid forwarding identity")
    return "mneby-fwd-"+sha((kind+"\0"+node).encode("ascii"))[:12]
def message(r):
    require(type(r) is dict and set(r)==FIELDS and type(r["schemaVersion"]) is int and r["schemaVersion"]==1 and r["kind"] in ("dns-meter","telemt-admin") and
      isinstance(r["nodeId"],str) and NODE.fullmatch(r["nodeId"]) and r["sshUser"]==dedicated_user(r["kind"],r["nodeId"]) and
      isinstance(r["sshHost"],str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}",r["sshHost"]) and ".." not in r["sshHost"] and r["approvedPrivateForwarding"] is True and r["subscriberPublicationAllowed"] is False,"Invalid forwarding review")
    ip=ipaddress.IPv4Address(r["sshIpv4"]);require(str(ip)==r["sshIpv4"] and ip.is_global and r["sshIpv4"] not in PROTECTED,"Only independently reviewed new host IP")
    require(all(isinstance(r[k],str) and SHA.fullmatch(r[k]) for k in ("sshHostKeySha256","forwardingSshSha256","descriptorSha256","controllerPublicSha256")),"Missing forwarding pins")
    require(isinstance(r["forwardingSshPublic"],str) and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}",r["forwardingSshPublic"]),"Dedicated Ed25519 key required")
    parsed=parse_ssh_pub(r["forwardingSshPublic"].encode("ascii"));blob=base64.b64decode(parsed,validate=True);require(sha(blob)==r["forwardingSshSha256"],"Wrong forwarding key")
    start=utc_seconds(r["issuedAt"]);end=utc_seconds(r["expiresAt"]);require(0<end-start<=30*86400,"Unbounded forwarding review")
    if r["kind"]=="dns-meter":
        require(r["localSocketPath"]=="/run/mneby-replacement-dns/meter.sock" and type(r["remotePort"]) is int and 19096<=r["remotePort"]<=19159,"Invalid dedicated metering port/socket")
    else:
        require(r["sshHost"]==r["nodeId"]+".mnebyvpn.site" and r["localSocketPath"]=="/run/mneby-replacement-telemt/"+r["nodeId"]+".sock" and r["remotePort"]==9096,"Invalid Telemt forwarding target")
    return compact(["MNEBYVPN_REPLACEMENT_PRIVATE_FORWARD_V1",1,r["kind"],r["nodeId"],r["sshHost"],r["sshIpv4"],r["sshHostKeySha256"],r["sshUser"],r["forwardingSshPublic"],r["forwardingSshSha256"],r["localSocketPath"],r["remotePort"],r["descriptorSha256"],r["controllerPublicSha256"],r["issuedAt"],r["expiresAt"],True,False])
def descriptor_digest(r,desc):
    message(r)
    if r["kind"]=="dns-meter":
        require(type(desc) is dict and set(desc)=={"version","nodeId","controllerHost","controllerSshHostKeySha256","socketPath"} and desc["version"]==1 and
          desc["nodeId"]==r["nodeId"] and desc["controllerHost"]==r["sshHost"] and desc["controllerSshHostKeySha256"]==r["sshHostKeySha256"] and desc["socketPath"]==r["localSocketPath"],"DNS forwarding differs from signed runtime transport")
        return sha(compact(["MNEBYVPN_REPLACEMENT_DNS_METER_TRANSPORT_V1",1,desc["nodeId"],desc["controllerHost"],desc["controllerSshHostKeySha256"],desc["socketPath"]]))
    require(type(desc) is dict and set(desc)=={"nodeId","nodeHostKeySha256","socketPath"} and desc["nodeId"]==r["nodeId"] and desc["nodeHostKeySha256"]==r["sshHostKeySha256"] and desc["socketPath"]==r["localSocketPath"],"Telemt forwarding differs from signed runtime transport")
    return sha(compact(["MNEBYVPN_REPLACEMENT_TELEMT_TRANSPORT_V1",1,desc["nodeId"],desc["nodeHostKeySha256"],desc["socketPath"]]))
def verify_review(r,desc,controller,expected,now,*,verify=openssl_verify):
    body=message(r);require(sha(body)==expected and descriptor_digest(r,desc)==r["descriptorSha256"] and utc_seconds(r["issuedAt"])-15<=now<utc_seconds(r["expiresAt"]),"Forwarding review expired or differs")
    pub=protected_read(controller,100);require(len(pub)==44 and pub.startswith(bytes.fromhex("302a300506032b6570032100")) and sha(pub)==r["controllerPublicSha256"],"Wrong forwarding review signer")
    blob=base64.b64decode(r["forwardingSshPublic"].split()[1],validate=True);require(blob[-32:]!=pub[-32:],"Forwarding identity cannot be controller signer")
    sig=r["signature"];require(isinstance(sig,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",sig),"Missing forwarding signature")
    b=base64.urlsafe_b64decode(sig+"==");require(len(b)==64 and base64.urlsafe_b64encode(b).decode().rstrip("=")==sig,"Noncanonical forwarding signature")
    verify(controller,b,body);return r
def server_plan(r):
    message(r);user=r["sshUser"];port=r["remotePort"];public=r["forwardingSshPublic"]
    auth=f'restrict,port-forwarding,permitopen="127.0.0.1:{port}",command="/bin/false" {public} private-{user}\n'
    sshd=f"""# Dedicated forwarding-only identity; validate with sshd -t before any reload.
Match User {user}
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:{port}
    PermitListen none
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    GatewayPorts no
    MaxSessions 0
    ForceCommand /bin/false
Match all
"""
    return {"user":user,"authorized_keys":auth,"sshd_config":sshd,"remotePort":port,"remoteBind":"127.0.0.1","publicActivation":False}
def check_known(r,known):
    message(r)
    require(isinstance(known,bytes) and len(known)<=4096 and known.endswith(b"\n") and known.count(b"\n")==1,"One exact known host required")
    fields=known.decode("ascii").strip().split(" ")
    require(len(fields)==3 and fields[0]==r["sshHost"] and fields[1]=="ssh-ed25519","Wrong SSH alias")
    parsed=parse_ssh_pub(("ssh-ed25519 "+fields[2]).encode());blob=base64.b64decode(parsed,validate=True)
    require(sha(blob)==r["sshHostKeySha256"],"SSH host key pin mismatch")
def client_args(r,known_path,key_path):
    message(r)
    for p in (known_path,key_path):require(isinstance(p,Path) and p.is_absolute() and ".." not in p.parts,"Protected absolute key path required")
    return ["/usr/bin/ssh","-F","/dev/null","-N","-T","-o","BatchMode=yes","-o","IdentitiesOnly=yes","-o","PasswordAuthentication=no","-o","KbdInteractiveAuthentication=no",
       "-o","StrictHostKeyChecking=yes","-o","HostKeyAlgorithms=ssh-ed25519","-o","UserKnownHostsFile="+str(known_path),"-o","GlobalKnownHostsFile=/dev/null","-o","UpdateHostKeys=no","-o","HostKeyAlias="+r["sshHost"],"-o","HostName="+r["sshIpv4"],"-o","ForwardAgent=no","-o","ControlMaster=no","-o","ProxyCommand=none","-o","ExitOnForwardFailure=yes","-o","StreamLocalBindMask=0177","-o","StreamLocalBindUnlink=no","-o","ServerAliveInterval=15","-o","ServerAliveCountMax=2","-o","ConnectTimeout=8","-i",str(key_path),"-L",r["localSocketPath"]+":127.0.0.1:"+str(r["remotePort"]),r["sshUser"]+"@"+r["sshHost"]]

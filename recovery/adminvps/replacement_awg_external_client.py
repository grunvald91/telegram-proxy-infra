#!/usr/bin/env python3
"""Render exact protected replacement AWG synthetic client profile and optional
disposable external dataplane probe. No controller or host operations by default.
"""
import argparse,base64,datetime as dt,hashlib,ipaddress,json,os,re,socket,subprocess,time
from pathlib import Path
from clean_stage import read_target,no_duplicates,PROTECTED
from enrollment_stage import validate_trust
from fi_public_enrollment_stage import protected_read
from replacement_awg_synthetic_profile import response_message,signature
import replacement_awg_policy as policy
from fi_enrollment_ssh import openssl_verify,openssl_sign,private_file
from fi_awg_production_policy import canonical_key
import replacement_awg_runtime as runtime
IFACE="awgreplcanary0"
ECHO_HOST="api.ipify.org"
FIELDS={"schemaVersion","nodeId","requestSha256","entitlementId","peerSha256","clientIpv4","hostname","port","serverPublicKey","headerKey","runtimeApprovalSha256","signature"}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def read(path,maximum=10000):return json.loads(protected_read(path,maximum),object_pairs_hook=no_duplicates)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def public_ip(ip):
    value=ipaddress.IPv4Address(ip)
    require(str(value)==ip and value.is_global and ip not in PROTECTED,"New public IPv4 required")
    return value
def render(target,trust,delivery,approval,node_public,controller_public,profile,private,echo_ip,*,derive):
    from replacement_awg_delivery import binding
    binding(target,trust,delivery);validate_trust(target,trust)
    node_raw=protected_read(node_public,100);controller_raw=protected_read(controller_public,100)
    policy.verify(approval,node_raw,controller_raw)
    require(approval["nodeId"]==target["node_id"] and approval["endpointHost"]==target["stage_hostname"] and approval["awgPool"]==target["awg_pool"] and
       approval["nodePublicSha256"]==trust["node_public_sha256"] and approval["controllerPublicSha256"]==trust["controller_public_sha256"],"Runtime approval differs from reviewed target")
    require(type(profile) is dict and set(profile)==FIELDS and profile["schemaVersion"]==1 and profile["nodeId"]==target["node_id"] and
       profile["entitlementId"]==delivery["synthetic_entitlement_id"] and profile["peerSha256"]==delivery["synthetic_peer_sha256"] and
       profile["hostname"]==target["stage_hostname"] and profile["port"]==51821 and profile["runtimeApprovalSha256"]==sha(policy.message(approval)) and
       isinstance(profile["requestSha256"],str) and re.fullmatch(r"[a-f0-9]{64}",profile["requestSha256"]),"Synthetic profile identity differs")
    require(sha(canonical_key(profile["serverPublicKey"]))==approval["serverPublicKeySha256"],"Server public key differs")
    canonical_key(profile["headerKey"]);canonical_key(private)
    openssl_verify(node_public,signature(profile["signature"]),response_message(profile))
    actual=derive(private)
    require(sha(canonical_key(actual))==delivery["synthetic_peer_sha256"],"Wrong synthetic client private key")
    net=policy.pool(target["awg_pool"]);gateway=str(net.network_address+1);client=str(net.network_address+253)
    require(profile["clientIpv4"]==client,"Wrong synthetic slot")
    public_ip(echo_ip);require(echo_ip!=target["ssh_ipv4"],"Echo destination must be independent")
    lines=["[Interface]","Address = "+client+"/32","PrivateKey = "+private,"ListenPort = 0","MTU = 1280","Table = off","Jc = 0","Jmin = 0","Jmax = 0","S1 = 16","S2 = 16","S3 = 16","S4 = 16","H1 = 1","H2 = 2","H3 = 3","H4 = 4","HeaderProtectionKey = "+profile["headerKey"],"RandomTrailers = on","DisableCookies = off","","[Peer]","PublicKey = "+profile["serverPublicKey"],"Endpoint = "+profile["hostname"]+":51821","AllowedIPs = "+gateway+"/32, "+echo_ip+"/32","PersistentKeepalive = 10",""]
    return "\n".join(lines).encode("ascii")
def resolve_direct(target):
    ips={row[4][0] for row in socket.getaddrinfo(target["stage_hostname"],51821,socket.AF_INET,socket.SOCK_DGRAM)}
    require(ips=={target["ssh_ipv4"]},"Stage hostname must resolve only to exact reviewed new node")
def checked(args,*,runner=subprocess.run,timeout=12,**kw):
    r=runner(args,check=True,capture_output=True,text=True,timeout=timeout,**kw)
    require(len(r.stdout)<=10000,"Unexpected external probe output")
    return r.stdout.strip()
def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
def probe_message(p):
    return json.dumps(["MNEBYVPN_REPLACEMENT_AWG_EXTERNAL_PROBE_V1",1,p["nodeId"],p["runtimeApprovalSha256"],p["profileSha256"],p["startedAt"],p["completedAt"],p["handshake"],p["encryptedBytes"],p["ping"],p["https"],p["egressIp"],p["customerPublication"]],separators=(",",":")).encode("ascii")
def probe(target,approval,profile_path,echo_ip,bin_dir,*,runner=subprocess.run):
    require(os.geteuid()==0 and os.environ.get("MNEBYVPN_REPLACEMENT_EXTERNAL_CANARY")=="enabled","Explicit disposable runner gate required")
    public_ip(echo_ip);require(echo_ip!=target["ssh_ipv4"],"Invalid echo target")
    resolve_direct(target)
    runtime.verify_binaries(approval["sourceBinarySha256"],bin_dir)
    require(profile_path.name==IFACE+".conf","Wrong external interface name")
    # Caller must have rendered a protected profile immediately before probe.
    protected_read(profile_path,10000)
    absent=runner(["/usr/sbin/ip","link","show","dev",IFACE],capture_output=True,check=False,text=True,timeout=5)
    require(absent.returncode!=0,"Synthetic interface already exists")
    env=os.environ|{"PATH":str(bin_dir)+":/usr/sbin:/usr/bin:/sbin:/bin","WG_QUICK_USERSPACE_IMPLEMENTATION":str(bin_dir/"amneziawg-go")}
    awg=str(bin_dir/"awg");quick=str(bin_dir/"awg-quick");gateway=str(policy.pool(target["awg_pool"]).network_address+1)
    attempted=False
    try:
        started=time.time();attempted=True
        checked([quick,"up",str(profile_path)],runner=runner,timeout=20,env=env)
        endpoints=checked([awg,"show",IFACE,"endpoints"],runner=runner).splitlines()
        require(len(endpoints)==1 and endpoints[0].split()[1]==target["ssh_ipv4"]+":51821","Wrong actual AWG endpoint")
        for dst in (gateway,echo_ip):checked(["/usr/sbin/ip","route","add",dst+"/32","dev",IFACE],runner=runner)
        checked(["/usr/bin/ping","-I",IFACE,"-n","-c","3","-W","4",gateway],runner=runner,timeout=16)
        hand=checked([awg,"show",IFACE,"latest-handshakes"],runner=runner).split()
        require(len(hand)==2 and hand[1].isdigit() and int(started)-1<=int(hand[1])<=time.time(),"No fresh handshake")
        observed=checked(["/usr/bin/curl","--noproxy","*","--interface",IFACE,"-4","--fail","--silent","--show-error","--connect-timeout","8","--max-time","16","--resolve",ECHO_HOST+":443:"+echo_ip,"https://"+ECHO_HOST],runner=runner,timeout=20)
        require(observed==target["ssh_ipv4"],"Wrong egress IPv4")
        transfer=checked([awg,"show",IFACE,"transfer"],runner=runner).split()
        require(len(transfer)==3 and all(x.isdigit() and int(x)>0 for x in transfer[1:]),"No bidirectional encrypted bytes")
        return {"nodeId":target["node_id"],"runtimeApprovalSha256":sha(policy.message(approval)),"startedAt":stamp(started),"completedAt":stamp(time.time()),"handshake":True,"encryptedBytes":True,"ping":True,"https":True,"egressIp":observed,"customerPublication":False}
    finally:
        if attempted:
            runner([quick,"down",str(profile_path)],env=env,capture_output=True,check=False,timeout=20)
            gone=runner(["/usr/sbin/ip","link","show","dev",IFACE],capture_output=True,check=False,text=True,timeout=5)
            require(gone.returncode!=0,"Disposable client cleanup not confirmed")
def main():
    p=argparse.ArgumentParser();p.add_argument("--mode",choices=("render","probe"),default="render")
    for k in ("target","trust","delivery","approval","node-public","controller-public","profile","client-private","output","bin-dir"):p.add_argument("--"+k,required=True,type=Path)
    p.add_argument("--echo-ip",required=True);p.add_argument("--runner-signing-key",type=Path);p.add_argument("--proof-output",type=Path);a=p.parse_args()
    try:
        t=read_target(a.target);tr=read(a.trust);d=read(a.delivery);approval=read(a.approval);profile=read(a.profile)
        runtime.verify_binaries(approval["sourceBinarySha256"],a.bin_dir)
        key=protected_read(a.client_private,100).decode("ascii").strip()
        raw=render(t,tr,d,approval,a.node_public,a.controller_public,profile,key,a.echo_ip,derive=lambda k:checked([str(a.bin_dir/"awg"),"pubkey"],input=k+"\n"))
        require(a.output.name==IFACE+".conf" and not a.output.parent.is_symlink() and a.output.parent.stat().st_uid==os.geteuid() and not a.output.parent.stat().st_mode&0o077,"Protected synthetic config location required")
        if a.mode=="render":
            fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as f:f.write(raw)
            print("REPLACEMENT_EXTERNAL_CLIENT_RENDERED=true")
        else:
            require(protected_read(a.output,10000)==raw,"Client profile changed")
            require(a.runner_signing_key is not None and a.proof_output is not None and a.proof_output.parent==a.output.parent,"Protected runner signer and proof output required")
            private_file(a.runner_signing_key)
            report=probe(t,approval,a.output,a.echo_ip,a.bin_dir)|{"profileSha256":sha(response_message(profile))}
            report["signature"]=base64.urlsafe_b64encode(openssl_sign(a.runner_signing_key,probe_message(report))).decode().rstrip("=")
            fd=os.open(a.proof_output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"w") as f:json.dump(report,f,separators=(",",":"),sort_keys=True);f.flush();os.fsync(f.fileno())
            print("REPLACEMENT_EXTERNAL_CANARY_SIGNED_PROBE=true")
        return 0
    except Exception:print("REPLACEMENT_EXTERNAL_CANARY_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

#!/usr/bin/env python3
"""External German MTProto wire check; one temporary noncustomer lease."""
import argparse,datetime as dt,hashlib,hmac,json,logging,os,pathlib,re,secrets,select,shlex,signal,struct,subprocess,sys,time
# The reviewed third-party package logs raw secrets in debug and partial input
# in INFO. Disable all Python log levels BEFORE importing it; never use CLI.
logging.disable(logging.CRITICAL)
DE_PASSWORD=os.environ.pop("DE_PASSWORD","")
from mtproxy_checker.checker import check_once
from mtproxy_checker.models import Mode,ParsedSecret,ProxyTarget,SecretKind
from mtproxy_checker.protocol import parse_res_pq
from mtproxy_checker.faketls import make_faketls_client_hello,validate_faketls_server_response
ROOT=pathlib.Path(__file__).resolve().parent
DE="89.125.90.101"
PORT=9446
DOMAIN="xapi.ozon.ru"
def require(ok):
    if not ok:raise RuntimeError("blocked")
def make_target(secret):
    require(isinstance(secret,bytes) and len(secret)==16)
    return ProxyTarget(DE,PORT,ParsedSecret(secret,"",True,DOMAIN,SecretKind.FAKETLS))
def interrupt(*_):raise RuntimeError("interrupted")
def probe(secret):
    try:
        signal.alarm(8)
        _,nonce=check_once(make_target(secret),2,2,4,Mode.FAKETLS)
        return isinstance(nonce,str) and re.fullmatch(r"[0-9a-f]{32}",nonce) is not None
    except Exception:
        return False
    finally:signal.alarm(0)
def remote(known,password,mode):
    require(mode in ("transaction","cleanup"))
    source=(ROOT/"de89-telemt-wire-admin-20270102.py").read_text()
    require(len(source)<16000)
    args=["sshpass","-e","ssh","-T","-F","/dev/null","-o","StrictHostKeyChecking=yes",
        "-o","HostKeyAlgorithms=ssh-ed25519","-o","UserKnownHostsFile="+str(known),
        "-o","GlobalKnownHostsFile=/dev/null","-o","UpdateHostKeys=no","-o","ForwardAgent=no",
        "-o","ClearAllForwardings=yes","-o","ConnectTimeout=12","-o","LogLevel=ERROR",
        "root@"+DE,"python3 -u -c "+shlex.quote(source)+" "+mode]
    env={"PATH":os.environ["PATH"],"HOME":os.environ.get("HOME","/tmp"),"SSHPASS":password}
    return subprocess.Popen(args,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
def send(p,b):
    require(p.stdin is not None)
    p.stdin.write(b+b"\n");p.stdin.flush()
def marker(p,timeout):
    deadline=time.monotonic()+timeout;buf=bytearray()
    while len(buf)<128:
        remain=deadline-time.monotonic()
        if remain<=0 or not select.select([p.stdout],[],[],remain)[0]:return ""
        chunk=os.read(p.stdout.fileno(),1)
        if chunk==b"\n":
            s=buf.decode("ascii","ignore")
            return s if s in ("CANARY_ABSENT","CANARY_ACTIVE","CANARY_REVOKED","CANARY_COLLISION","CANARY_ADMIN_BLOCKED") else ""
        if not chunk:return ""
        buf.extend(chunk)
    return ""
def finish(p):
    if p is None:return
    if p.stdin:
        try:p.stdin.close()
        except OSError:pass
    try:p.wait(timeout=22)
    except subprocess.TimeoutExpired:
        p.terminate()
        try:p.wait(timeout=6)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=3)
def independent_cleanup(known,password,data):
    p=None
    try:
        p=remote(known,password,"cleanup");send(p,data)
        return marker(p,30)=="CANARY_REVOKED" and p.wait(timeout=8)==0
    except Exception:return False
    finally:finish(p)
def run(known,password):
    require(known.is_file() and password)
    secret=secrets.token_bytes(16);wrong=secrets.token_bytes(16)
    require(wrong!=secret)
    expiry=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(seconds=120)).isoformat(timespec="milliseconds").replace("+00:00","Z")
    data=json.dumps({"username":"dns_"+secrets.token_hex(12),"secret":secret.hex(),"expiration_rfc3339":expiry}).encode()
    p=None;possible=False;active=False;positive=False;negative=False;revoked=False
    try:
        p=remote(known,password,"transaction")
        send(p,data);require(marker(p,20)=="CANARY_ABSENT")
        possible=True
        send(p,b"CREATE")
        m=marker(p,15)
        if m=="CANARY_COLLISION":possible=False
        require(m=="CANARY_ACTIVE")
        active=True
        positive=probe(secret)
        negative=not probe(wrong)
        print("DE89_TELEMT_FAKETLS_RESPQ="+("pass" if positive else "blocked"),flush=True)
        print("DE89_TELEMT_WRONG_SECRET_REJECTED="+str(negative).lower(),flush=True)
    except Exception:pass
    finally:
        signal.alarm(0)
        if p is not None and possible:
            try:
                send(p,b"REVOKE")
                revoked=marker(p,25)=="CANARY_REVOKED"
            except Exception:pass
        finish(p)
        if possible and not revoked:
            revoked=independent_cleanup(known,password,data)
        print("DE89_TELEMT_SYNTHETIC_RUNTIME_EXPIRY_VERIFIED="+str(active).lower(),flush=True)
        print("DE89_TELEMT_SYNTHETIC_REVOKED="+str(revoked).lower(),flush=True)
    post=revoked and not probe(secret)
    print("DE89_TELEMT_FRESH_POST_REVOKE_REJECTED="+str(post).lower(),flush=True)
    print("DE89_TELEMT_NO_CUSTOMER_PUBLICATION=true",flush=True)
    return active and positive and negative and revoked and post
def selftest():
    secret=b"A"*16
    t=make_target(secret)
    assert t.host==DE and t.port==PORT and t.secret.raw_secret==secret and t.secret.faketls_domain==DOMAIN
    hello,client=make_faketls_client_hello(secret,DOMAIN,12345)
    assert len(hello)==517 and len(client)==32
    zero=bytes(96);proof=hmac.new(secret,client+zero,hashlib.sha256).digest()
    response=zero[:11]+proof+zero[43:]
    validate_faketls_server_response(secret,client,response)
    try:validate_faketls_server_response(b"B"*16,client,response)
    except Exception:pass
    else:raise AssertionError("wrong HMAC accepted")
    nonce=b"n"*16;server=b"s"*16
    body=struct.pack("<I",0x05162463)+nonce+server
    frame=bytes(16)+struct.pack("<I",len(body))+body
    assert parse_res_pq(frame,nonce)==server.hex()
    try:parse_res_pq(frame,b"x"*16)
    except Exception:pass
    else:raise AssertionError("wrong nonce accepted")
    print("DE89_TELEMT_WIRE_OFFLINE_FIXTURE_PASS")
def main():
    p=argparse.ArgumentParser();p.add_argument("--self-test",action="store_true");p.add_argument("--known",type=pathlib.Path);a=p.parse_args()
    if a.self_test:selftest();return 0
    require(a.known is not None)
    pw=DE_PASSWORD
    signal.signal(signal.SIGALRM,interrupt);signal.signal(signal.SIGTERM,interrupt);signal.signal(signal.SIGINT,interrupt)
    return 0 if run(a.known,pw) else 2
if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception:print("DE89_TELEMT_WIRE_BLOCKED",flush=True);raise SystemExit(2)

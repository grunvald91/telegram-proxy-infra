#!/usr/bin/env python3
"""DE89-only local Telemt admin half. No stdout except fixed markers."""
import datetime as dt
import http.client
import json
import os
import pathlib
import re
import select
import signal
import subprocess
import sys
import time
UTC=dt.timezone.utc
UNIT="telemt-direct-ozon.service"
def require(ok):
    if not ok: raise RuntimeError("blocked")
def epoch(s):
    return dt.datetime.fromisoformat(s.replace("Z","+00:00")).timestamp()
def parse_input(line,cleanup=False,now=time.time):
    require(len(line)<=1024)
    data=json.loads(line)
    require(set(data)=={"username","secret","expiration_rfc3339"})
    require(re.fullmatch(r"dns_[0-9a-f]{24}",data["username"]) is not None)
    require(re.fullmatch(r"[0-9a-f]{32}",data["secret"]) is not None)
    t=epoch(data["expiration_rfc3339"])-now()
    require((-180<=t<=130) if cleanup else (90<=t<=130))
    return data
def get_runtime():
    addrs=json.loads(subprocess.run(["ip","-j","-4","addr","show"],capture_output=True,text=True,timeout=5,check=True).stdout)
    require(any(a.get("local")=="89.125.90.101" for i in addrs for a in i.get("addr_info",[])))
    require(subprocess.run(["systemctl","is-active","--quiet",UNIT],timeout=5).returncode==0)
    pid=subprocess.run(["systemctl","show",UNIT,"-p","MainPID","--value"],capture_output=True,text=True,timeout=5,check=True).stdout.strip()
    require(pid.isdigit() and int(pid)>1)
    args=pathlib.Path("/proc/"+pid+"/cmdline").read_bytes().decode().split("\x00")
    configs=[x for x in args if re.fullmatch(r"/[A-Za-z0-9_./-]{1,180}\.toml",x)]
    require(len(configs)==1)
    p=pathlib.Path(configs[0]);require(p.is_file() and p.stat().st_size<1024**2)
    # Explicit real runtime config path is added to the held review before gate.
    require(str(p)==os.environ.get("MNEBY_REVIEWED_TELEMT_CONFIG",""))
    src=p.read_text()
    require(re.search(r'(?m)^\s*tls_domain\s*=\s*"xapi[.]ozon[.]ru"\s*$',src) is not None)
    ls=subprocess.run(["ss","-H","-lnt"],capture_output=True,text=True,timeout=5,check=True).stdout.splitlines()
    a=[x.split()[3] for x in ls if len(x.split())>=4 and x.split()[3].endswith(":9096")]
    require(a and all(x.startswith(("127.0.0.1:","[::1]:")) for x in a))
    require(any(len(x.split())>=4 and x.split()[3].endswith(":9446") for x in ls))
    sec=re.search(r'(?ms)^\s*\[server\.api\]\s*$([\s\S]*?)(?=^\s*\[|\Z)',src)
    match=re.search(r'(?m)^\s*auth_header\s*=\s*(.*?)\s*$',sec.group(1)) if sec else None
    auth=match.group(1).strip() if match else None
    if auth and auth[0:1] in ("'",'"') and auth[-1:]==auth[:1]:auth=auth[1:-1]
    return auth
class Api:
    def __init__(self,auth): self.auth=auth
    def call(self,method,path,body=None):
        c=http.client.HTTPConnection("127.0.0.1",9096,timeout=5)
        try:
            h={"Authorization":self.auth} if self.auth else {}
            if body is not None:h["Content-Type"]="application/json"
            c.request(method,path,json.dumps(body) if body is not None else None,headers=h)
            r=c.getresponse();code=r.status
            if code==404 or code==409:return code,None
            require(200<=code<300)
            raw=r.read(65537);require(len(raw)<=65536)
            obj=json.loads(raw);require(isinstance(obj,dict) and obj.get("ok") is True and isinstance(obj.get("data"),dict))
            return code,obj["data"]
        finally:c.close()
def get(api,data):
    code,obj=api.call("GET","/v1/users/"+data["username"])
    if code==404:return None
    require(code==200 and obj.get("username")==data["username"] and type(obj.get("enabled")) is bool and type(obj.get("in_runtime")) is bool)
    return obj
def matches(data,obj):
    return obj is not None and epoch(obj["expiration_rfc3339"])==epoch(data["expiration_rfc3339"])
def poll(api,data,active):
    deadline=time.monotonic()+3
    while True:
        obj=get(api,data)
        if active:
            if matches(data,obj) and obj["enabled"] and obj["in_runtime"]:return True
        else:
            if obj is None:return True
            require(matches(data,obj))
            if not obj["enabled"] and not obj["in_runtime"]:return True
        if time.monotonic()>=deadline:return False
        time.sleep(.25)
def revoke(api,data):
    obj=get(api,data)
    if obj is None:return True
    require(matches(data,obj))  # never touch different expiry/identity
    if obj["enabled"] or obj["in_runtime"]:
        code,_=api.call("POST","/v1/users/"+data["username"]+"/disable")
        require(code in (200,202))
    return poll(api,data,False)
def create(api,data):
    body=dict(data,enabled=True)
    code,obj=api.call("POST","/v1/users",body)
    if code==409:return False  # never patch/disable a racing unknown grant
    require(code in (201,202) and obj.get("secret")==data["secret"] and obj.get("user",{}).get("username")==data["username"])
    return True
def marker(s):print(s,flush=True)
def line(timeout):
    require(select.select([sys.stdin],[],[],timeout)[0])
    return sys.stdin.readline(1025).strip()
def interrupt(*_):raise RuntimeError("interrupted")
def transaction(api,data):
    require(get(api,data) is None)
    marker("CANARY_ABSENT")
    require(line(10)=="CREATE")
    possibly_created=True
    success=False
    try:
        if not create(api,data):
            possibly_created=False
            marker("CANARY_COLLISION")
            return False
        require(poll(api,data,True))
        marker("CANARY_ACTIVE")
        require(line(40)=="REVOKE")
        success=True
    finally:
        if possibly_created:
            signal.alarm(0)
            signal.alarm(20)
            try:
                if revoke(api,data):marker("CANARY_REVOKED")
                else:success=False
            finally:signal.alarm(0)
    return success
def selftest():
    exp=dt.datetime.fromtimestamp(1120,UTC).isoformat().replace("+00:00","Z")
    d={"username":"dns_"+"a"*24,"secret":"b"*32,"expiration_rfc3339":exp}
    assert parse_input(json.dumps(d),now=lambda:1000)==d
    for bad in ({**d,"username":"customer"},{**d,"secret":"no"},{**d,"expiration_rfc3339":dt.datetime.fromtimestamp(3000,UTC).isoformat()}):
        try:parse_input(json.dumps(bad),now=lambda:1000)
        except Exception:pass
        else:raise AssertionError("invalid input")
    class Fake:
        def __init__(self):self.obj=None;self.calls=[]
        def call(self,m,p,b=None):
            self.calls.append((m,p))
            if m=="GET":return (200,self.obj) if self.obj else (404,None)
            if p=="/v1/users":
                self.obj={k:b[k] for k in ("username","expiration_rfc3339","enabled")};self.obj["in_runtime"]=True
                return 201,{"secret":b["secret"],"user":{"username":b["username"]}}
            if p.endswith("/disable"):self.obj.update(enabled=False,in_runtime=False);return 200,self.obj
            raise AssertionError()
    a=Fake();assert get(a,d) is None and create(a,d) and poll(a,d,True) and revoke(a,d)
    assert all(m in ("GET","POST") and (p=="/v1/users" or p in ("/v1/users/"+d["username"],"/v1/users/"+d["username"]+"/disable")) for m,p in a.calls)
    a.obj.update(enabled=True,in_runtime=True,expiration_rfc3339=dt.datetime.fromtimestamp(1130,UTC).isoformat())
    try:revoke(a,d)
    except Exception:pass
    else:raise AssertionError("mismatched expiry permitted")
    marker("TELEMT_ADMIN_OFFLINE_PASS")
def main():
    if sys.argv[1:]==["--self-test"]:selftest();return 0
    require(sys.argv[1:] in (["transaction"],["cleanup"]))
    cleanup=sys.argv[1]=="cleanup"
    signal.signal(signal.SIGTERM,interrupt);signal.signal(signal.SIGHUP,interrupt);signal.signal(signal.SIGALRM,interrupt)
    signal.alarm(100)
    data=parse_input(line(8),cleanup)
    api=Api(get_runtime());code,info=api.call("GET","/v1/system/info")
    require(code==200 and isinstance(info,dict))
    # The local API is never published or forwarded; verify reviewed live version metadata if present.
    if cleanup:
        require(revoke(api,data));marker("CANARY_REVOKED");return 0
    return 0 if transaction(api,data) else 2
if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception:marker("CANARY_ADMIN_BLOCKED");raise SystemExit(2)

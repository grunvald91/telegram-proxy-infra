#!/usr/bin/env python3
"""Run a separately signed private SSH forwarding client or local metering bridge.
No invocation in PR tests, no user creation or sshd changes. Explicit run gate.
"""
import argparse,asyncio,json,os,signal,stat,subprocess,time
from pathlib import Path
from clean_stage import no_duplicates
from fi_public_enrollment_stage import protected_read
from replacement_private_forwarding import verify_review,client_args,check_known,server_plan,require,utc_seconds
MAX=4096
def read(path,limit=4096):return json.loads(protected_read(path,limit),object_pairs_hook=no_duplicates)
def protected_dir(path):
    st=path.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,"Unprotected private socket directory")
def private_socket(path):
    protected_dir(path.parent);st=path.lstat();require(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,"Unprotected private socket")
    return st.st_ino
def run_client(review,known,key,*,popen=subprocess.Popen,runner=subprocess.run):
    check_known(review,protected_read(known,4096))
    protected_read(key,8192)
    pub=runner(["/usr/bin/ssh-keygen","-y","-P","","-f",str(key)],check=True,capture_output=True,text=True,timeout=8).stdout.strip()
    require(" ".join(pub.split()[:2])==review["forwardingSshPublic"],"Wrong private forwarding key")
    path=Path(review["localSocketPath"]);protected_dir(path.parent)
    require(not path.exists() and not path.is_symlink(),"Local forwarding socket already exists")
    child=popen(client_args(review,known,key),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    inode=None;stopped=False
    def stop(*_):
        nonlocal stopped
        stopped=True
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    try:
        deadline=time.monotonic()+15
        while time.monotonic()<deadline and not stopped:
            require(child.poll() is None,"Forwarding SSH process exited")
            if path.exists():
                inode=private_socket(path);break
            time.sleep(0.2)
        require(inode is not None,"Private socket startup not verified")
        while child.poll() is None and not stopped and time.time()<utc_seconds(review["expiresAt"]):
            require(private_socket(path)==inode,"Forwarding socket replaced")
            time.sleep(0.5)
        return 0 if stopped else 2
    finally:
        if child.poll() is None:
            child.terminate()
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3)
        if path.exists() and inode is not None and private_socket(path)==inode:path.unlink()
async def meter_bridge(review):
    require(review["kind"]=="dns-meter","Only dedicated meter loopback bridge allowed")
    target=Path("/run/mneby-replacement-dns-controller")/(review["nodeId"]+".sock")
    private_socket(target)
    active=0
    async def handle(reader,writer):
        nonlocal active
        active+=1;upstream=None
        try:
            if active>32 or time.time()>=utc_seconds(review["expiresAt"]):return
            async def exchange():
                nonlocal upstream
                raw=await reader.readline()
                if not raw.endswith(b"\n") or not 1<=len(raw)-1<=MAX:return
                private_socket(target)
                reply,upstream=await asyncio.open_unix_connection(str(target),limit=MAX+1)
                upstream.write(raw);await upstream.drain()
                data=await reply.readline()
                if not data.endswith(b"\n") or not 1<=len(data)-1<=MAX:return
                writer.write(data);await writer.drain()
            await asyncio.wait_for(exchange(),timeout=4)
        except (ValueError,OSError,asyncio.TimeoutError):pass
        finally:
            for stream in (upstream,writer):
                if stream is not None:
                    stream.close()
                    try:await asyncio.wait_for(stream.wait_closed(),timeout=1)
                    except (OSError,asyncio.TimeoutError):pass
            active-=1
    server=await asyncio.start_server(handle,host="127.0.0.1",port=review["remotePort"],limit=MAX+1,backlog=32)
    async with server:
        while time.time()<utc_seconds(review["expiresAt"]):await asyncio.sleep(0.5)
    return 2
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--mode",choices=("plan","client","meter-bridge"),default="plan")
    for k in ("review","descriptor","controller","known-hosts","identity"):p.add_argument("--"+k,type=Path,required=k in ("review","descriptor","controller"))
    p.add_argument("--review-sha256",required=True);a=p.parse_args()
    try:
        review=verify_review(read(a.review),read(a.descriptor),a.controller,a.review_sha256,time.time())
        if a.mode=="plan":
            print(json.dumps(server_plan(review),sort_keys=True));return 0
        require(os.geteuid()==0 and os.environ.get("MNEBYVPN_REPLACEMENT_PRIVATE_FORWARDING")=="enabled","Explicit new-host forwarding gate required")
        if a.mode=="client":
            require(a.known_hosts and a.identity,"Dedicated protected SSH files required")
            return run_client(review,a.known_hosts,a.identity)
        return asyncio.run(meter_bridge(review))
    except Exception:print("REPLACEMENT_PRIVATE_FORWARDING_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

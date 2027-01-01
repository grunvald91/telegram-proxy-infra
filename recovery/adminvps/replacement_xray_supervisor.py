#!/usr/bin/env python3
"""Private replacement Xray supervisor: stale/invalid membership stops child.
No public listener, no enable/installation, no use of legacy host state.
"""
import argparse,hashlib,json,os,re,signal,subprocess,time
from pathlib import Path
from clean_stage import STATE_ROOT,no_duplicates
from fi_public_enrollment_stage import protected_dir,protected_read
from vpn_stage import _hash_binary
from replacement_xray_runtime import require,material_digest,verify_release,verified_snapshot,observe,config,atomic_json,compact

XRAY=Path("/opt/xray/xray")
def read(path,limit=4096):return json.loads(protected_read(path,limit),object_pairs_hook=no_duplicates)
def context(node):
    require(node.parent==STATE_ROOT and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",node.name),"Wrong replacement Xray node")
    protected_dir(node);protected_dir(node/"vpn");work=node/"xray-private";protected_dir(work)
    target=read(node/"replacement-target.json");trust=read(node/"replacement-trust.json")
    require(target["node_id"]==node.name,"Wrong target")
    manifest=read(node/"vpn/vpn-stage-manifest.json",10000);template=protected_read(node/"vpn/xray-config.json",100000)
    material=material_digest(target,manifest,template)
    require(manifest.get("identity_public_sha256")==trust["node_public_sha256"] and _hash_binary(XRAY,True)==manifest["xray_sha256"],"Unreviewed Xray binary or node key")
    expected=protected_read(work/"release.sha256",65).decode("ascii").strip()
    require(re.fullmatch(r"[a-f0-9]{64}",expected),"Missing private Xray release pin")
    return node,work,target,trust,manifest,template,material,expected
def current(ctx,now):
    node,work,t,u,m,template,material,expected=ctx
    require(not (work/"private-xray-disabled").exists() and not (work/"private-xray-disabled").is_symlink(),"Private Xray gate disabled")
    controller=node/"controller-access.spki"
    verify_release(t,u,read(work/"private-release.json"),controller,expected,material)
    raw=protected_read(work/"snapshot.json",700000)
    snapshot=verified_snapshot(t,u,expected,controller,raw,now)
    observe(work/"highwater.json",snapshot)
    return config(t,m,template,snapshot,now)

class Supervisor:
    def __init__(self,ctx,*,popen=subprocess.Popen,runner=subprocess.run,now=time.time):
        self.ctx,self.popen,self.runner,self.now=ctx,popen,runner,now
        self.child=None;self.hash=None
    def stop(self):
        if self.child is not None and self.child.poll() is None:
            self.child.terminate()
            try:self.child.wait(timeout=4)
            except subprocess.TimeoutExpired:self.child.kill();self.child.wait(timeout=3)
        self.child=None;self.hash=None
    def step(self):
        try:
            desired=current(self.ctx,self.now())
            checksum=hashlib.sha256(compact(desired)).hexdigest()
            if checksum==self.hash and self.child is not None and self.child.poll() is None:return True
            # Stop first so a revoked UUID cannot remain admitted while config
            # validation/startup fails. No fallback to previous active grants.
            self.stop();path=self.ctx[1]/"active-private.json"
            if path.exists() or path.is_symlink():protected_read(path,700000)
            atomic_json(path,desired)
            self.runner([str(XRAY),"run","-test","-config",str(path)],check=True,capture_output=True,timeout=8)
            require(current(self.ctx,self.now())==desired,"Membership changed before child start")
            self.child=self.popen([str(XRAY),"run","-config",str(path)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            require(self.child.poll() is None,"Xray child exited")
            self.hash=checksum
            return True
        except Exception:
            self.stop();return False
def unit_source(node):
    require(re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",node),"Invalid Xray service node")
    app="/opt/mnebyvpn-nodekit/replacement-xray/"+node
    work="/var/lib/mnebyvpn-nodekit/"+node+"/xray-private"
    return f"""[Unit]
Description=Reviewed replacement private WebSocket and REALITY {node}
[Service]
Type=simple
ExecStart=/usr/bin/python3 {app}/replacement_xray_supervisor.py --node-id {node}
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths={work}
UMask=0077
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
KillMode=control-group
StandardOutput=null
StandardError=null
Restart=no
"""
def main():
    p=argparse.ArgumentParser();p.add_argument("--node-id",required=True);a=p.parse_args()
    try:
        require(os.geteuid()==0 and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",a.node_id),"Invalid node")
        ctx=context(STATE_ROOT/a.node_id);s=Supervisor(ctx);stopped=False
        def stop(*args):
            nonlocal stopped
            stopped=True
        signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
        try:
            while not stopped:
                healthy=s.step()
                time.sleep(0.5 if healthy else 2)
        finally:s.stop()
        return 0
    except Exception:return 2
if __name__=="__main__":raise SystemExit(main())

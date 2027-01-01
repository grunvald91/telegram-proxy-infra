#!/usr/bin/env python3
"""Preflight/watchdog for separately reviewed ingress; never starts anything."""
import argparse,hashlib,json,os,re,ssl,subprocess,sys,time
from pathlib import Path
from clean_stage import STATE_ROOT,no_duplicates
from fi_public_enrollment_stage import protected_dir,protected_read
from replacement_public_ingress import verify_release,render,require,sha
APP=Path("/opt/mnebyvpn-nodekit/replacement-ingress")
def read(p,limit=4096):return json.loads(protected_read(p,limit),object_pairs_hook=no_duplicates)
def call(args,*,runner=subprocess.run):
    return runner(args,check=True,capture_output=True,text=True,timeout=8).stdout.strip()
def active(unit,runner):
    return runner(["/usr/bin/systemctl","is-active","--quiet",unit],check=False,capture_output=True,timeout=5).returncode==0
def check(node,*,runner=subprocess.run,now=time.time):
    require(node.parent==STATE_ROOT and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",node.name),"Wrong reviewed ingress node")
    target=read(node/"replacement-target.json");trust=read(node/"replacement-trust.json");require(target["node_id"]==node.name,"Wrong local target")
    state=node/"public-ingress";protected_dir(state)
    require(not (state/"public-ingress-disabled").exists() and not (state/"public-ingress-disabled").is_symlink(),"Ingress deny gate")
    expected=protected_read(state/"release.sha256",65).decode().strip()
    release=verify_release(target,trust,read(state/"release.json"),node/"controller-access.spki",expected,now(),runner=runner)
    for kind,dirname,disable in (("dns","dns-candidate","private-dns-disabled"),("xray","xray-private","private-xray-disabled"),("telemt","telemt-private","private-telemt-disabled")):
        work=node/dirname;protected_dir(work)
        require(not (work/disable).exists() and not (work/disable).is_symlink(),"Private runtime disabled")
        require(protected_read(work/"release.sha256",65).decode().strip()==release[kind+"ReleaseSha256"],"Private runtime release differs")
    catalog=read(node/"dns-candidate/catalog.json",700000)
    files=render(target,release,catalog)
    require(protected_read(state/"front.conf",200000)==files["front.conf"],"Ingress front config drift")
    app=APP/node.name;sni=app/"sni.conf";meta=sni.lstat()
    require(sni.is_file() and not sni.is_symlink() and meta.st_uid==0 and not meta.st_mode&0o022 and sni.read_bytes()==files["sni.conf"],"SNI config drift")
    cert=state/"tls/fullchain.pem";key=state/"tls/privkey.pem"
    require(sha(protected_read(cert,200000))==release["websocketCertificateSha256"],"Unreviewed WebSocket certificate")
    protected_read(key,200000)
    require("does match certificate" in call(["/usr/bin/openssl","x509","-in",str(cert),"-noout","-checkhost",target["stage_hostname"]],runner=runner),"Wrong WebSocket certificate hostname")
    call(["/usr/bin/openssl","x509","-in",str(cert),"-noout","-checkend","86400"],runner=runner)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(str(cert),str(key))
    units={
       "127.0.0.1:18854":"mneby-replacement-dns-"+node.name+".service",
       "127.0.0.1:18855":"mneby-replacement-dns-"+node.name+"-origin.service",
       "127.0.0.1:18946":"mneby-replacement-xray-"+node.name+".service",
       "127.0.0.1:2054":"mneby-replacement-xray-"+node.name+".service",
       "127.0.0.1:9447":"mneby-replacement-telemt-"+node.name+".service",
       "127.0.0.1:9096":"mneby-replacement-telemt-"+node.name+".service"
    }
    for unit in set(units.values())|{"mnebyvpn-replacement-awg-egress@"+node.name+".service"}:require(active(unit,runner),"Required private runtime inactive")
    rows=[row.split() for row in call(["/usr/bin/ss","-H","-lntp"],runner=runner).splitlines()]
    for address,unit in units.items():
        matching=[row for row in rows if len(row)>=6 and row[3]==address]
        require(len(matching)==1,"Private listener missing or duplicated")
        pids=re.findall(r"pid=(\d+)", " ".join(matching[0]))
        require(pids and all(unit in Path("/proc",pid,"cgroup").read_text() for pid in pids),"Private listener not owned by reviewed unit")
    return release
def main():
    p=argparse.ArgumentParser();p.add_argument("--node-id",required=True);p.add_argument("--watch",action="store_true");a=p.parse_args()
    try:
        require(os.geteuid()==0 and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",a.node_id),"Wrong private identity")
        node=STATE_ROOT/a.node_id
        if a.watch:
            while True:check(node);time.sleep(2)
        else:check(node)
        return 0
    except Exception:return 2
if __name__=="__main__":raise SystemExit(main())

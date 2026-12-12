#!/usr/bin/env python3
"""Commit the reviewed Sites family to the existing shared stable checkpoint."""
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import socket
import ssl
import sys
import time

SCRIPTS=Path(__file__).resolve().parent
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,SCRIPTS/file)
    assert spec and spec.loader
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

sites=load('sites','mnebydns-shared-chatgpt-sites.py')
bulk=load('bulk','mnebydns-108-bulk-deploy-20261112.py')
owner=bulk.owner
HOSTS=('chatgpt.site','pocket-grove.hedgehoglw.chatgpt.site')
CONTROL=('chatgpt.com','www.youtube.com')

def exact(path):
    code="import sys;sys.stdout.write(open(sys.argv[1],'rb').read().hex())"
    return bytes.fromhex(owner.ssh('de',shlex.join(['python3','-c',code,path]),40)).decode('utf8')

def require(ok,reason):
    if not ok:raise RuntimeError(reason)

def probe(host,ip):
    with socket.create_connection((ip,443),timeout=10) as raw:
        raw.settimeout(10)
        with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as tls:
            tls.sendall(('GET / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
            m=re.match(rb'HTTP/1[.]\d ([1-5]\d\d)',tls.makefile('rb').readline(256))
            require(m is not None,'http_invalid')
            return int(m[1])

def verify():
    owner.oracle_canary_check(HOSTS[0],True)
    owner.oracle_canary_check(HOSTS[1],True)
    for h in HOSTS:
        owner.tls_public_route(h)
        # External DE plus external RU. External runner route to RU may
        # be unavailable; the existing RU-side strict TLS gate above stays mandatory.
        code=probe(h,sites.DE)
        require(200<=code<400,'Sites_DE_HTTP_failure')
        print('SHARED_SITES_DE_HTTPS',h,code,flush=True)
    for h in CONTROL:
        with socket.create_connection((sites.DE,443),timeout=7) as tcp:
            with ssl.create_default_context().wrap_socket(tcp,server_hostname=h):pass
    print('SHARED_SITES_PUBLIC_DNS_TLS_AND_CONTROLS=PASS',flush=True)

def release():
    require(os.getenv('GITHUB_EVENT_NAME')=='push' and os.getenv('GITHUB_REF')=='refs/heads/fix/permanent-chatgpt-sites-20261213','reviewed_branch_only')
    runid=bulk.RUNID
    require(re.fullmatch(r'[1-9][0-9]{8,12}',runid),'invalid_run')
    require(owner.live_checkpoint_unchanged(),'shared_checkpoint_drift')
    bulk.batch.ensure_quiet()
    # Existing verified origin pair. Check again on DE before editing.
    code="""import socket,ssl,sys
hosts=('chatgpt.site','pocket-grove.hedgehoglw.chatgpt.site')
ips=('104.18.22.186','104.18.23.186')
for h in hosts:
    observed={r[4][0] for r in socket.getaddrinfo(h,443,socket.AF_INET,socket.SOCK_STREAM)}
    assert observed and observed<=set(ips)
    for ip in ips:
        with socket.create_connection((ip,443),timeout=6) as s:
            with ssl.create_default_context().wrap_socket(s,server_hostname=h): pass
print('ORIGIN_OK')
"""
    require(owner.ssh('de',shlex.join(['python3','-c',code]),40)=='ORIGIN_OK','origin_tls_preflight_failed')
    core=exact('/opt/mnebydns-dot/Corefile');nginx=exact('/etc/nginx/nginx.conf')
    new_core,count=sites.render_core(core);new_nginx=sites.nginx(nginx,sites.ORIGINS[0])
    require(count==1,'unexpected_root_zone_count')
    require(owner.live_checkpoint_unchanged(),'shared_checkpoint_changed_during_render')
    out=bulk.OUTPUT
    out.mkdir(mode=0o700,exist_ok=False)
    files={'dns.before':core,'nginx.before':nginx,'dns.pilot':new_core,'nginx.pilot':new_nginx}
    plan={'family':'chatgpt.site','rules':sorted(sites.RULES),'root_blocks':count}
    for key,value in files.items():
        p=out/key;p.write_text(value);p.chmod(0o600)
        plan[key.replace('.','_')+'_sha256']=hashlib.sha256(value.encode()).hexdigest()
    (out/'plan.json').write_text(json.dumps(plan))
    # Reuse the production lock, stable-checkpoint compare, independent
    # fail-safe timer, reload helper and permanent checkpoint confirmation.
    bulk.transfer([])
    deadline=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=60)).strftime('%Y-%m-%d %H:%M:%S UTC')
    confirmed=False
    try:
        require(owner.live_checkpoint_unchanged(),'shared_checkpoint_drift_before_stage')
        response=owner.ssh('de',shlex.join(['bash',bulk.WORK+'/stage.sh',bulk.WORK,runid,deadline]),170)
        require('MASS_BULK_STAGE_ACTIVE=true' in response,'stage_not_acknowledged')
        print('SHARED_SITES_STAGE_ACTIVE=true',flush=True)
        # Cache TTL is 30 s; give the newly loaded policy a bounded window
        # before treating a stale DNS response as a regression.
        for attempt in range(3):
            try:
                verify();break
            except (OSError,ValueError,RuntimeError) as e:
                if attempt==2:raise
                print('SHARED_SITES_VERIFY_RETRY',type(e).__name__,flush=True)
                time.sleep(12)
        response=owner.ssh('de',shlex.join(['bash',bulk.BASE+'/confirm.sh',bulk.BASE]),90)
        require(any(s in response for s in ('owner_domain_confirmed_stable=true','owner_domain_already_confirmed=true')),'confirmation_not_acknowledged')
        confirmed=True
        require(owner.live_checkpoint_unchanged(),'confirmed_checkpoint_drift')
        print('SHARED_SITES_PERMANENT_CHECKPOINT=true',flush=True)
    except Exception:
        if not confirmed:
            try:confirmed=owner.is_confirmed(runid)
            except Exception:pass
        if not confirmed:owner.rollback_or_unchanged(runid)
        raise

if __name__=='__main__':
    if sys.argv[1:]==['--test']:
        sites.self_test()
        print('SHARED_SITES_RELEASE_OFFLINE=PASS')
    elif sys.argv[1:]==['--release']:release()
    else:raise SystemExit(2)

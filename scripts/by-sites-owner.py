#!/usr/bin/env python3
"""Temporary Sites routing for exactly one existing BY owner grant."""
import contextlib, fcntl, hashlib, http.client, ipaddress, json, os, re, socket, ssl, stat, subprocess, sys, tempfile, time
from pathlib import Path
ROOT=Path('/var/lib/mnebydns/by-de89-owner-v1')
DROP=Path('/etc/systemd/system/mnebydns-by-dot.service.d/70-shared-de-policy.conf')
NG=Path('/etc/nginx/nginx.conf')
UNIT='mnebydns-by-dot.service'
SAMPLES=('chatgpt.site','pocket-grove.hedgehoglw.chatgpt.site','transformer-architecture.petergostev.chatgpt.site')
ORIGINS=('104.18.22.186','104.18.23.186')
EDGE='89.125.90.101'
LABEL=r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
PAT=r'^(?:'+LABEL+r'[.])*chatgpt[.]site$'
MAP=re.compile(r'(?m)^([ \t]*)map[ \t]+\$ssl_preread_server_name[ \t]+\$direct_mtproxy_backend[ \t]*\{[ \t]*$')
MARK='# MNEBYDNS-BY-OWNER-SITES-20261208'
def need(b,reason):
    if not b: raise ValueError(reason)
def run(*a):return subprocess.run(a,check=True,capture_output=True,timeout=22).stdout
def read(p,limit=2_000_000):
    m=p.lstat()
    need(stat.S_ISREG(m.st_mode) and m.st_uid==0 and not m.st_mode&0o022 and m.st_size<=limit,'unsafe_source')
    return p.read_bytes()
def replace(p,b,mode):
    with tempfile.NamedTemporaryFile(dir=p.parent,delete=False) as f:
        q=Path(f.name)
        try:
            os.fchmod(f.fileno(),mode)
            f.write(b); f.flush(); os.fsync(f.fileno()); os.replace(q,p)
        finally:q.unlink(missing_ok=True)
@contextlib.contextmanager
def lock(p):
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600),'w') as f:
        fcntl.flock(f,fcntl.LOCK_EX);yield
def date_ms():return time.time_ns()//1_000_000
def check_grant():
    rows=json.loads(read(ROOT/'grants.json',2048))
    need(isinstance(rows,list) and len(rows)==1,'expected_one_existing_owner_grant')
    row=rows[0]; expiry=row.get('expiresAt')
    need(isinstance(expiry,int) and 180_000<=expiry-date_ms()<=86_400_000,'owner_pilot_expired_or_ending')
    return expiry
def render(source,origin):
    need(origin in ORIGINS and ipaddress.ip_address(origin).is_global,'unapproved_upstream')
    need(MARK not in source and 'chatgpt.site' not in source and 'chatgpt[.]site' not in source and r'chatgpt\.site' not in source,'existing_sites_rule')
    ms=list(MAP.finditer(source))
    need(len(ms)==1 and re.search(r'\bproxy_pass\s+\$direct_mtproxy_backend\s*;',source),'public_sni_map_not_editable_here')
    m=ms[0]
    # Quoted regex protects braces from the Nginx lexer. One fixed public origin;
    # caller-controlled SNI can never choose another target or port.
    insert='\n'+m[1]+'    '+MARK+'\n'+m[1]+'    "~*'+PAT+'" '+origin+':443;'
    return source[:m.end()]+insert+source[m.end():]
def response(ip,host):
    with socket.create_connection((ip,443),timeout=7) as sock:
        sock.settimeout(7)
        with ssl.create_default_context().wrap_socket(sock,server_hostname=host) as tls:
            tls.sendall(('GET / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
            r=http.client.HTTPResponse(tls);r.begin();return r.status
def origins():
    for ip in ORIGINS:
        try:
            statuses=[]
            for host in SAMPLES:
                found={x[4][0] for x in socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM)}
                need(ip in found and found<=set(ORIGINS),'provider_dns_drift')
                statuses.append(response(ip,host))
            need(all(200<=s<400 for s in statuses),'public_sample_unavailable')
            return ip,statuses
        except (OSError,ValueError,http.client.HTTPException):
            pass
    raise ValueError('no_verified_sites_origin')
def check_edge(out):
    for _ in range(4):
        try:
            if [response(EDGE,h) for h in SAMPLES]==out:return
        except (OSError,http.client.HTTPException):pass
        time.sleep(1)
    raise ValueError('sites_https_check_failed')
def revert(work,reason):
    with lock(work/'decision'):
        if (work/'accepted').exists() and reason=='failure':return
        for path, key, mode in ((DROP,'drop',0o644),(NG,'nginx',0o644)):
            cur=read(path); old=read(work/(key+'.before')); new=read(work/(key+'.after'))
            need(cur in (old,new),'rollback_refused_concurrent_config_change')
        # Roll DNS back first so no new resolutions point at a removed route.
        replace(DROP,read(work/'drop.before'),0o644)
        run('systemctl','daemon-reload');run('systemctl','restart',UNIT)
        replace(NG,read(work/'nginx.before'),0o644)
        run('nginx','-t');run('systemctl','reload','nginx.service')
        replace(work/'restored',b'yes',0o600)
def stage(work):
    need(not ROOT.is_symlink() and (ROOT/'committed').is_file(),'unexpected_runtime')
    with lock(ROOT/'owner-issuance.lock'):
        expire=check_grant()
        run('systemctl','is-active','--quiet',UNIT)
        source=read(DROP)
        m=re.fullmatch(rb'\[Service\]\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_FILE=(/var/lib/mnebydns/by-de89-owner-v1/policy-shared-([0-9a-f]{64})[.]json)\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_SHA256=\2\n',source)
        need(m is not None,'unexpected_base_dropin')
        raw=read(Path(m[1].decode()),500000)
        need(hashlib.sha256(raw).hexdigest()==m[2].decode(),'source_digest_mismatch')
        rules=json.loads(raw); add={'chatgpt.site','*.chatgpt.site'}
        need(isinstance(rules,list) and 500<=len(rules)<=30000 and len(set(rules))==len(rules) and not set(rules)&add,'unexpected_shared_policy')
        updated=(json.dumps(sorted(set(rules)|add),separators=(',',':'))+'\n').encode()
        digest=hashlib.sha256(updated).hexdigest()
        candidate=ROOT/('policy-by-sites-'+digest+'.json')
        drop=source.replace(m[1],str(candidate).encode()).replace(m[2],digest.encode())
        cfg=read(NG)
        need(stat.S_IMODE(NG.stat().st_mode)==0o644 and stat.S_IMODE(DROP.stat().st_mode)==0o644,'unexpected_live_permissions')
        origin,statuses=origins()
        config=render(cfg.decode(),origin).encode()
        for p,b in (('drop.before',source),('drop.after',drop),('nginx.before',cfg),('nginx.after',config)):
            replace(work/p,b,0o600)
        run('nginx','-t','-c',str(work/'nginx.after'))
        tag='mnebydns-by-sites-'+work.name.split('.')[-1]
        invoke=('/usr/bin/python3','-B',str(Path(__file__).resolve()),str(work))
        run('systemd-run','--unit='+tag+'-undo','--on-active=160s',*invoke,'failure')
        try:
            with lock(work/'decision'):
                need(read(NG)==cfg and read(DROP)==source and not (work/'restored').exists(),'concurrent_config_change')
                replace(NG,config,0o644)
                run('nginx','-t');run('systemctl','reload','nginx.service')
                check_edge(statuses)
                replace(candidate,updated,0o644)
                replace(DROP,drop,0o644)
                run('systemctl','daemon-reload');run('systemctl','restart',UNIT)
                run('systemctl','is-active','--quiet',UNIT)
                # Same grant, hostname, certificate and lifetime; no new profile.
                need(check_grant()==expire,'owner_grant_changed')
                for attempt in range(12):
                    try:
                        with socket.create_connection(('127.0.0.1',18857),timeout=2):
                            break
                    except OSError:
                        time.sleep(.5)
                else:
                    raise ValueError('pilot_listener_not_ready')
                check_edge(statuses)
                seconds=max(1,(expire-date_ms())//1000)
                run('systemd-run','--unit='+tag+'-expire','--on-active='+str(seconds)+'s',*invoke,'expiry')
                replace(work/'accepted',b'yes',0o600)
        except BaseException:
            revert(work,'failure')
            raise
        run('systemctl','stop',tag+'-undo.timer')
        print('BY_SITES_HTTPS_VERIFIED=3 BY_SITES_POLICY_RULES='+str(len(rules)+2)+' EXISTING_GRANT_UNCHANGED=true',flush=True)
def main():
    if sys.argv[1:]==['--test']:
        sample='stream {\n  map $ssl_preread_server_name $direct_mtproxy_backend {\n    default "";\n  }\n  server { proxy_pass $direct_mtproxy_backend; }\n}\n'
        r=render(sample,ORIGINS[0])
        assert re.search(r'\n[ ]+~|# MNEBYDNS',r)
        for h in SAMPLES:assert re.fullmatch(PAT,h)
        for h in ['evilchatgpt.site','chatgpt.site.example.net','bad-.chatgpt.site','localhost']:
            assert not re.fullmatch(PAT,h)
        print('BY_SITES_OFFLINE=PASS');return
    need(len(sys.argv)==3,'bad_args')
    work=Path(sys.argv[1]);op=sys.argv[2]
    need(re.fullmatch(r'/var/lib/mnebydns/[.]by-sites[.][A-Za-z0-9]{8}',str(work)) and not work.is_symlink() and work.stat().st_uid==0 and stat.S_IMODE(work.stat().st_mode)==0o700,'unsafe_workdir')
    if op=='stage':stage(work)
    elif op in ('failure','expiry'):revert(work,op)
    else:raise ValueError('bad_operation')
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('BY_SITES_STOP='+str(e) if isinstance(e,ValueError) else 'BY_SITES_STOP='+type(e).__name__,flush=True)
        sys.exit(2)

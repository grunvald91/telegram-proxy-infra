#!/usr/bin/env python3
"""Stage isolated MNEBYVPN public runtime on DE, retaining the pinned RU database."""
import os,sys,pathlib,re,json,subprocess,shutil,tempfile,time,socket
base=pathlib.Path('/opt/mnebyvpn-web-relocated')
private=base/'private'
root=base/'rootfs'
route,sha=sys.argv[1:]
assert route in ('10.66.77.2','188.120.254.223')
assert sha=='8547c6eacd5d161e0830f9346da0c2af7f889311'
def run(*args,check=True):
    return subprocess.run(args,check=check,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def write(path,content,mode):
    path=pathlib.Path(path)
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:f.write(content)
        os.chmod(tmp,mode);os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def probe(port,path,host=None,expected=200):
    args=['curl','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','--connect-timeout','4','--max-time','10']
    if host:args+=['--resolve',f'{host}:{port}:127.0.0.1',f'https://{host}{path}']
    else:args+=[f'http://127.0.0.1:{port}{path}']
    p=run(*args,check=False)
    return p.returncode==0 and p.stdout==str(expected)
def wait_probe(fun,msg):
    for _ in range(25):
        if fun():return
        time.sleep(1)
    raise RuntimeError(msg)
tunnel=pathlib.Path('/etc/systemd/system/mnebyvpn-web-relocated-tunnel.service')
unit=pathlib.Path('/etc/systemd/system/mnebyvpn-web-relocated.service')
nginx=pathlib.Path('/etc/nginx/nginx.conf')
vhost=pathlib.Path('/etc/nginx/sites-available/mnebyvpn-relocated.conf')
enabled=pathlib.Path('/etc/nginx/sites-enabled/mnebyvpn-relocated.conf')
httpconf=pathlib.Path('/etc/nginx/conf.d/98-mnebyvpn-relocated-acme.conf')
backup=private/'nginx.conf.before'
assert not any(p.exists() for p in (vhost,enabled,httpconf,backup))
if tunnel.exists() or unit.exists():
    assert tunnel.is_file() and unit.is_file()
    assert 'Description=MNEBYVPN web dedicated private forwarding' in tunnel.read_text()
    assert 'Description=MNEBYVPN public web on DE' in unit.read_text()
    assert all(run('systemctl','is-active',p.name,check=False).returncode!=0 for p in (tunnel,unit))
    tunnel.unlink();unit.unlink()
# Resolve a dedicated non-root host identity before chroot.
import pwd,grp
try:grp.getgrnam('mnebyweb-app')
except KeyError:run('groupadd','--system','mnebyweb-app')
try:u=pwd.getpwnam('mnebyweb-app')
except KeyError:
    run('useradd','--system','--no-create-home','--gid','mnebyweb-app','--shell','/usr/sbin/nologin','mnebyweb-app')
    u=pwd.getpwnam('mnebyweb-app')
assert u.pw_uid!=0

assert (root/'usr/local/bin/node').exists()
assert (root/'srv/mnebyvpn/apps/web/src/server.ts').is_file()
# Numeric UID 1000 from existing reviewed container, host does not need a new user.
assert run('chroot',str(root),'/usr/local/bin/node','--version').stdout.strip()=='v22.16.0'
for n in ('etc/resolv.conf','etc/hosts'):
    p=root/n
    if p.is_symlink():p.unlink()
    p.touch()
if (private/'env.json').exists():
    raw=json.loads((private/'env.json').read_text())
    env={}
    for e in raw:
        k,sep,v=e.partition('=')
        assert sep and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',k)
        assert '\x00' not in v and '\n' not in v and '\r' not in v
        env[k]=v
    assert env.get('WEB_BASE_URL')=='https://mnebyvpn.site'
    assert env.get('MNEBYVPN_ENV')=='production'
    assert env.get('WEB_PORT')=='8792'
    def quoted(v):return '"'+v.replace('\\','\\\\').replace('"','\\"')+'"'
    # Root-only environment stored exactly; do not print secret values.
    write(private/'web.env',''.join(k+'='+quoted(v)+'\n' for k,v in env.items()),0o600)
    (private/'env.json').unlink()
else:
    assert (private/'web.env').is_file() and (private/'web.env').stat().st_mode & 0o777 == 0o600
tunnel_text=f"""[Unit]
Description=MNEBYVPN web dedicated private forwarding
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/ssh -NT -o BatchMode=yes -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={private}/source_known_hosts -o GlobalKnownHostsFile=/dev/null -o HostKeyAlias=188.120.254.223 -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o ConnectTimeout=10 -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -i {private}/tunnel_key -L 127.0.0.1:55433:127.0.0.1:55433 -L 127.0.0.1:8793:127.0.0.1:8793 -L 127.0.0.1:8794:127.0.0.1:8794 mnebyweb-relay@{route}
Restart=always
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
[Install]
WantedBy=multi-user.target
"""
unit_text=f"""[Unit]
Description=MNEBYVPN public web on DE
After=network-online.target mnebyvpn-web-relocated-tunnel.service
Wants=network-online.target
Requires=mnebyvpn-web-relocated-tunnel.service
[Service]
Type=simple
RootDirectory={root}
WorkingDirectory=/srv/mnebyvpn
EnvironmentFile={private}/web.env
User=mnebyweb-app
Group=mnebyweb-app
ExecStart=/usr/local/bin/node --experimental-strip-types apps/web/src/server.ts
MountAPIVFS=yes
BindReadOnlyPaths=/etc/resolv.conf:/etc/resolv.conf /etc/hosts:/etc/hosts
PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=strict
CapabilityBoundingSet=
RestrictSUIDSGID=yes
TasksMax=96
MemoryMax=300M
CPUQuota=40%
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
"""
created=False;route_changed=False
try:
    write(tunnel,tunnel_text,0o644);write(unit,unit_text,0o644);created=True
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now',tunnel.name)
    def tunnel_ready():
        # PostgreSQL SSLRequest response must really originate at database.
        try:
            with socket.create_connection(('127.0.0.1',55433),timeout=4) as s:
                s.settimeout(4);s.sendall(bytes.fromhex('0000000804d2162f'))
                return s.recv(1) in (b'S',b'N')
        except OSError:return False
    wait_probe(tunnel_ready,'Database tunnel handshake failed')
    print('DE_DB_PRIVATE_TUNNEL=PASS')
    run('systemctl','enable','--now',unit.name)
    wait_probe(lambda:probe(8792,'/healthz'),'Web local health failed')
    # Recheck plan/catalog and auth; no real user, trial or purchase.
    for p in ('/','/api/plans','/api/auth/options','/neo.css','/robots.txt','/sitemap.xml'):
        assert probe(8792,p), 'Local site route failed: '+p
    plans=run('curl','-fsS','--max-time','10','http://127.0.0.1:8792/api/plans').stdout
    assert isinstance(json.loads(plans),dict)
    print('DE_LOCAL_WEB=PASS')
    text=(private/'source-vhost.conf').read_text()
    assert re.search(r'listen\s+127\.0\.0\.1:18449\s+ssl\b',text)
    assert re.search(r'server_name\s+mnebyvpn\.site\s+www\.mnebyvpn\.site\s*;',text)
    assert 'proxy_pass http://127.0.0.1:8792' in text
    # Keep the existing web routing contract; certificates are copied only for this hostname.
    sourcecert='/etc/letsencrypt/live/mnebyvpn.site/'
    assert sourcecert+'fullchain.pem' in text and sourcecert+'privkey.pem' in text
    text=text.replace(sourcecert,str(base/'tls')+'/')
    old=nginx.read_text()
    maps=list(re.finditer(r'(map\s+\$ssl_preread_server_name\s+\$\w+\s*\{)([^{}]*)(\})',old,re.S))
    assert len(maps)==1 and 'default' in maps[0][2]
    m=maps[0]
    assert not re.search(r'(?m)^\s*(?:www\.)?mnebyvpn\.site\s+',m[2])
    next_conf=old[:m.start(2)]+'\n        mnebyvpn.site 127.0.0.1:18449;\n        www.mnebyvpn.site 127.0.0.1:18449;'+m[2]+old[m.end(2):]
    shutil.copy2(nginx,backup)
    write(vhost,text,0o644)
    enabled.symlink_to(vhost)
    acme=base/'acme'
    acme.mkdir(mode=0o755)
    write(httpconf,f"""server {{
    listen 80;
    server_name mnebyvpn.site www.mnebyvpn.site;
    location ^~ /.well-known/acme-challenge/ {{ root {acme}; }}
    location / {{ return 301 https://mnebyvpn.site$request_uri; }}
}}
""",0o644)
    write(nginx,next_conf,nginx.stat().st_mode & 0o777)
    route_changed=True
    run('nginx','-t')
    run('systemctl','reload','nginx')
    wait_probe(lambda:probe(443,'/','mnebyvpn.site'),'DE TLS origin failed')
    assert probe(443,'/','www.mnebyvpn.site',301)
    assert probe(443,'/api/plans','mnebyvpn.site')
    write(base/'active_sha',sha+'\n',0o644)
    print('DE_NGINX_TLS=PASS')
    print('DE_STAGE_READY=PASS')
except BaseException as e:
    # Never leave a partial TLS route enabled. Keep private staged files for review.
    if route_changed:
        shutil.copy2(backup,nginx)
    for p in (enabled,vhost,httpconf):
        if p.is_symlink() or p.exists():p.unlink()
    if route_changed:
        run('nginx','-t',check=False);run('systemctl','reload','nginx',check=False)
    if created:
        run('systemctl','disable','--now',unit.name,check=False)
        run('systemctl','disable','--now',tunnel.name,check=False)
    # No exception object for commands that could contain sensitive data.
    print('DE_STAGE_FAILED='+type(e).__name__,file=sys.stderr)
    if isinstance(e,RuntimeError):print(str(e),file=sys.stderr)
    raise SystemExit(2)

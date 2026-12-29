#!/usr/bin/env python3
"""Disable only public site on RU after external DE origin and authoritative DNS gates."""
import fcntl,json,os,pathlib,re,shutil,subprocess,tempfile,time
def run(*a,check=True):
    return subprocess.run(a,text=True,capture_output=True,check=check)
def code(url,resolve=None):
    a=['curl','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','--connect-timeout','4','--max-time','8']
    if resolve:a+=['--resolve',resolve]
    return run(*a,url,check=False).stdout
assert os.geteuid()==0
locks=[]
for path in ('/run/lock/mnebyvpn-public-prepare.lock','/run/lock/mnebyvpn-public-route.lock'):
    f=open(path,'a');fcntl.flock(f,fcntl.LOCK_EX);locks.append(f)
base=pathlib.Path('/opt/mnebyvpn/public')
marker=base/'web-relocated-to-de'
# External Germany health is checked by the workflow independently before SSH.
assert code('http://127.0.0.1:8793/readyz')=='200'
db=run('docker','inspect','-f','{{.State.Status}}','mnebyvpn-stage-postgres').stdout.strip()
assert db=='running'
name='mnebyvpn-public-web'
assert run('docker','inspect','-f','{{.Config.Image}}',name).stdout.strip()=='mnebyvpn-stage-web:8547c6eacd5d161e0830f9346da0c2af7f889311'
assert not marker.exists()
root=pathlib.Path('/etc/nginx')
links=[root/'sites-enabled/mnebyvpn-tls.conf',root/'sites-enabled/mnebyvpn-http.conf']
sources=[root/'sites-available/mnebyvpn-tls.conf',root/'sites-available/mnebyvpn-http.conf']
for p,s in zip(links,sources):
    assert p.is_symlink() and p.resolve()==s and s.is_file()
    names=re.findall(r'(?m)^\s*server_name\s+([^;]+);',s.read_text())
    assert names and all(set(x.split())<={'mnebyvpn.site','www.mnebyvpn.site'} for x in names)
# Only remove exact root/www SNI routes to website loopback.
matches=[]
pattern=r'(?m)^\s*(?:www\.)?mnebyvpn\.site\s+127\.0\.0\.1:18449\s*;[^\n]*\n?'
for p in root.rglob('*.conf'):
    if p.is_symlink() or 'sites-available' in p.parts or 'sites-enabled' in p.parts:continue
    try:s=p.read_text()
    except (OSError,UnicodeError):continue
    found=re.findall(pattern,s)
    if found:
        assert 'ssl_preread_server_name' in s
        assert len(found)==2
        matches.append((p,s))
assert len(matches)==1
p,old=matches[0]
renew=pathlib.Path('/etc/letsencrypt/renewal/mnebyvpn.site.conf')
backup=pathlib.Path(tempfile.mkdtemp(prefix='ru-web-retired-',dir='/opt/mnebyvpn/backups'))
os.chmod(backup,0o700)
shutil.copy2(p,backup/'stream-original.conf')
for s in sources:shutil.copy2(s,backup/s.name)
restore_renew=False
def restore():
    shutil.copy2(backup/'stream-original.conf',p)
    for l,s in zip(links,sources):
        if not s.exists():shutil.copy2(backup/s.name,s)
        if not l.exists():l.symlink_to(s)
    if restore_renew and (backup/'mnebyvpn.site.renewal.conf').exists():
        shutil.move(backup/'mnebyvpn.site.renewal.conf',renew)
    run('nginx','-t',check=False);run('systemctl','reload','nginx',check=False)
stage='before_map'
try:
    modified=re.sub(pattern,'\n',old)
    assert 'ssl_preread_server_name' in modified
    p.write_text(modified)
    for l,s in zip(links,sources):
        l.unlink()
        # Dormant copy already saved in private rollback backup.
        s.unlink()
    if renew.exists():
        shutil.move(renew,backup/'mnebyvpn.site.renewal.conf');restore_renew=True
    stage='nginx_config_test'
    check=run('nginx','-t',check=False)
    if check.returncode:
        # Only the error class, never full config or credentials.
        print('NGINX_TEST_FAILURE='+('missing_file' if 'No such file' in check.stderr else 'syntax_or_binding'))
        raise RuntimeError('nginx config verification')
    stage='nginx_reload'
    run('systemctl','reload','nginx')
    stage='active_config'
    active=run('nginx','-T').stdout
    assert not re.search(r'(?m)^\s*server_name\s+(?:www\.)?mnebyvpn\.site(?:\s|;)',active)
    assert not re.search(r'(?m)^\s*(?:www\.)?mnebyvpn\.site\s+127\.0\.0\.1:18449\s*;',active)
    stage='wait_old_tls_listener_closed'
    for _ in range(20):
        listeners=run('ss','-H','-lnt').stdout
        if not re.search(r':18449\s',listeners):break
        time.sleep(1)
    assert not re.search(r':18449\s',listeners)
except BaseException as e:
    restore()
    print('RU_SITE_NGINX_RETIRE_FAILED_STAGE='+stage+' '+type(e).__name__)
    print('RU_SITE_NGINX_RETIRE_FAILED_RESTORED')
    raise SystemExit(2)
# Existing data, bot, and workers untouched.
run('docker','update','--restart=no',name)
run('docker','stop','-t','10',name)
assert run('docker','inspect','-f','{{.State.Running}}',name).stdout.strip()=='false'
assert code('http://127.0.0.1:8792/healthz')!='200'
assert code('http://127.0.0.1:8793/readyz')=='200'
assert run('docker','inspect','-f','{{.State.Status}}','mnebyvpn-stage-postgres').stdout.strip()=='running'
marker.write_text('Website relocated to DE89; do not republish public vhost on RU188.\n')
os.chmod(marker,0o600)
print('RU_PUBLIC_VHOST_REMOVED=PASS')
print('RU_PUBLIC_APP_STOPPED=PASS')
print('RU_PUBLIC_CERT_RENEWAL_DISABLED=PASS')
print('RU_BOT_AND_DB_PRESERVED=PASS')

#!/usr/bin/env python3
"""Stage paid Belarus DoT aliases on the three existing release hosts."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

CONTROLLER = '188.120.254.223'
DE = '89.125.90.101'
FI = '217.11.167.91'
METER_PORT = 18865
DE_PORT = 18859
SSH_USER = 'mnebyvpn-by-meter-link'
SSH_HOME = Path('/var/lib/mnebyvpn-by-meter-link')
DB_ROLE = 'mnebyvpn_by_de_dns_node'
ROOT = Path('/etc/systemd/system')
RU_STATE = Path('/root/mnebyvpn-controller/config')
CRED = RU_STATE / 'by-de-dns-meter.dsn'
SSH_KEY = RU_STATE / 'by-de-dns-meter-ssh'
PROXY = 'mnebyvpn-by-de-dns-meter'
OWNER = Path('/var/lib/mnebydns/by-de89-owner-v1')
DE_ROOT = Path('/var/lib/mnebydns/by-de89-customers-v1')
DE_SERVICE = 'mnebydns-by-de-customer.service'
FI_SERVICE = 'mnebyvpn-fi-dns-country.service'
FI_SOCKET = 'mnebyvpn-fi-public-dot.socket'
FI_OVERRIDE = ROOT / (FI_SERVICE + '.d') / '20-customer-runtime.conf'
FI_ROOT = Path('/opt/mnebyvpn-fi-dns-customers-by-v1')
FI_STATE = Path('/var/lib/mnebyvpn-nodekit/fi-test-01/dns-auth')
FI_MARKER = FI_STATE / 'belarus-customer-dataplane.enable'
NGINX = Path('/etc/mnebydns/personal-sni/nginx.conf')


class Blocked(ValueError): pass


def need(value, reason):
    if not value:
        raise Blocked(reason)


def run(*argv, data=None, timeout=25):
    return subprocess.run(argv, input=data, capture_output=True, check=True, timeout=timeout).stdout


def active(unit):
    return subprocess.run(['systemctl','is-active','--quiet',unit],
                          capture_output=True,timeout=8).returncode == 0


def prop(unit, key):
    return run('systemctl','show','-p',key,'--value',unit).decode().strip()


def trusted(path, max_size=1_000_000):
    m = path.lstat()
    need(stat.S_ISREG(m.st_mode) and m.st_uid == 0 and not m.st_mode&0o022
         and m.st_nlink == 1 and 0 < m.st_size <= max_size,'untrusted_file')
    return path.read_bytes()


def write(path, data, mode=0o600):
    need(not path.is_symlink(),'unexpected_symlink')
    fd, name = tempfile.mkstemp(prefix='.mnebydns-by-',dir=path.parent)
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name,path)
    finally:
        Path(name).unlink(missing_ok=True)


def immutable(path, data, mode=0o600):
    if not path.exists() and not path.is_symlink():
        write(path,data,mode)
    need(trusted(path)==data,'retained_file_drift')


def on_host(address):
    lines = run('ip','-o','-4','address','show').decode().splitlines()
    need(os.geteuid()==0 and any(row.split()[3].partition('/')[0]==address for row in lines),
         'wrong_host')


def sql(query):
    return run('docker','exec','-i','mnebyvpn-stage-postgres','psql','-XqAt',
               '-v','ON_ERROR_STOP=1','-U','mnebyvpn_stage','-d','mnebyvpn_stage',
               data=query.encode()).decode().strip()


def install_controller(stage):
    on_host(CONTROLLER)
    binding = json.loads(run('docker','inspect','--format','{{json .HostConfig.PortBindings}}',
                             'mnebyvpn-stage-postgres'))
    need(binding.get('5432/tcp') == [{'HostIp':'127.0.0.1','HostPort':'55433'}],
         'canonical_database_not_private')
    need(sql("SELECT enabled FROM public.fi_dns_meter_gate WHERE singleton;")=='t','finland_gate_closed')
    if sql("SELECT to_regprocedure('public.belarus_de_dns_meter(text,text,uuid)') IS NULL;")=='t':
        sql(trusted(stage/'0160_belarus_de_dns_meter.sql').decode())
    existing = sql(f"SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='{DB_ROLE}');")=='t'
    if not CRED.exists() and not CRED.is_symlink():
        need(not existing,'scoped_database_identity_has_no_credential')
        pwd=secrets.token_hex(32)
        write(CRED,f'postgresql://{DB_ROLE}:{pwd}@127.0.0.1:{METER_PORT}/mnebyvpn_stage\n'.encode())
    raw=trusted(CRED,256)
    pattern=rf'postgresql://{DB_ROLE}:([a-f0-9]{{64}})@127\.0\.0\.1:{METER_PORT}/mnebyvpn_stage\n'
    match=re.fullmatch(pattern,raw.decode())
    need(match and stat.S_IMODE(CRED.stat().st_mode)==0o600,'unexpected_scoped_database_credential')
    if not existing:
        sql(f"""BEGIN;
          CREATE ROLE {DB_ROLE} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            CONNECTION LIMIT 12 PASSWORD '{match[1]}';
          GRANT CONNECT ON DATABASE mnebyvpn_stage TO {DB_ROLE};
          GRANT mnebyvpn_by_de_dns_meter TO {DB_ROLE};
        COMMIT;""")
    need(sql(f"""SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
      AND has_function_privilege('{DB_ROLE}','public.belarus_de_dns_meter(text,text,uuid)','EXECUTE')
      AND NOT has_function_privilege('{DB_ROLE}','public.reserve_personal_dns_query(text,uuid)','EXECUTE')
      AND NOT has_table_privilege('{DB_ROLE}','public.orders','SELECT')
      AND NOT has_table_privilege('{DB_ROLE}','public.personal_dns_credentials','SELECT')
      FROM pg_roles WHERE rolname='{DB_ROLE}';""")=='t','database_scope_unverified')

    if not SSH_KEY.exists():
        run('ssh-keygen','-q','-t','ed25519','-N','','-C','by-de-meter','-f',str(SSH_KEY))
    need(stat.S_IMODE(SSH_KEY.stat().st_mode)==0o600 and not SSH_KEY.is_symlink(),
         'untrusted_meter_ssh_key')
    public=trusted(SSH_KEY.with_suffix('.pub'),256)
    need(run('ssh-keygen','-y','-f',str(SSH_KEY)).split()[:2]==public.split()[:2],
         'meter_ssh_key_mismatch')
    pin=trusted(stage/'de.known_hosts',1024).decode()
    need(re.fullmatch(r'89\.125\.90\.101 ssh-ed25519 [A-Za-z0-9+/]+={0,2}\n',pin),
         'untrusted_existing_de_host_pin')
    immutable(RU_STATE/'by-de-dns-meter.known_hosts',pin.encode())
    print('BY_DNS_CONTROLLER=SCOPED_IDENTITY_READY',flush=True)


def install_de_transport(stage):
    on_host(DE)
    public=trusted(stage/'meter.pub',256).decode()
    need(re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2} by-de-meter\n',public),
         'invalid_meter_public_key')
    known=subprocess.run(['getent','passwd',SSH_USER],capture_output=True,check=False,text=True).stdout.strip()
    if not known:
        run('useradd','--system','--user-group','--home-dir',str(SSH_HOME),
            '--create-home','--shell','/usr/sbin/nologin',SSH_USER)
        known=run('getent','passwd',SSH_USER).decode().strip()
    parts=known.split(':')
    need(parts[0]==SSH_USER and parts[5:]==[str(SSH_HOME),'/usr/sbin/nologin'] and int(parts[2])!=0,
         'meter_ssh_identity_drift')
    need(SSH_HOME.is_dir() and not SSH_HOME.is_symlink(),'private_tunnel_home_missing')
    path=Path('/etc/ssh/sshd_config.d')/'98-mnebyvpn-by-meter.conf'
    authorized=Path('/etc/ssh')/'mnebyvpn-by-meter.keys'
    immutable(authorized,('restrict,port-forwarding,permitlisten="127.0.0.1:'+str(METER_PORT)+'" '+public).encode(),0o644)
    new=not path.exists()
    immutable(path,f"""Match User {SSH_USER}
    AuthorizedKeysFile {authorized}
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding remote
    PermitOpen none
    PermitListen 127.0.0.1:{METER_PORT}
    GatewayPorts no
    X11Forwarding no
    PermitTTY no
    ForceCommand /bin/false
Match all
""".encode(),0o644)
    try:
        run('/usr/sbin/sshd','-t')
        effective=run('/usr/sbin/sshd','-T','-C',f'user={SSH_USER},addr={CONTROLLER},host=controller')
        for line in (b'allowtcpforwarding remote',b'gatewayports no',b'passwordauthentication no',
                     b'forcecommand /bin/false',f'permitlisten 127.0.0.1:{METER_PORT}'.encode()):
            need(line in effective.splitlines(),'meter_ssh_restrictions_mismatch')
        run('systemctl','reload','ssh.service',timeout=25)
    except BaseException:
        if new:
            path.unlink(missing_ok=True)
            run('/usr/sbin/sshd','-t')
        raise
    print('BY_DNS_DE=RESTRICTED_METER_TRANSPORT_READY',flush=True)


def start_transport(_stage):
    on_host(CONTROLLER)
    immutable(ROOT/(PROXY+'.service'),f"""[Unit]
Description=Belarus DE DNS accounting through a loopback-only SSH tunnel
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=exec
ExecStart=/usr/bin/ssh -F /dev/null -N -T -i {SSH_KEY} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile={RU_STATE}/by-de-dns-meter.known_hosts -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -o ForwardAgent=no -R 127.0.0.1:{METER_PORT}:127.0.0.1:55433 {SSH_USER}@{DE}
Restart=on-failure
RestartSec=5s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_UNIX
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
IPAddressAllow={DE}/32

[Install]
WantedBy=multi-user.target
""".encode(),0o644)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now',PROXY+'.service',timeout=35)
    need(active(PROXY+'.service'),'private_meter_tunnel_inactive')
    print('BY_DNS_CONTROLLER=ENCRYPTED_METER_TRANSPORT_READY',flush=True)


def install_de(stage):
    on_host(DE)
    need(active('mnebydns-by-dot.service') and active('mnebydns-personal-sni-stream.service'),
         'existing_german_dns_unavailable')
    print('BY_DNS_DE_STAGE=EXISTING_EDGE_VERIFIED',flush=True)
    env = prop('mnebydns-by-dot.service','Environment')
    match = re.search(r'(?:^| )MNEBYDNS_BY_ROUTE_POLICY_FILE=([^ ]+)',env)
    digest = re.search(r'(?:^| )MNEBYDNS_BY_ROUTE_POLICY_SHA256=([a-f0-9]{64})(?: |$)',env)
    need(match and digest,'existing_german_policy_missing')
    policy = Path(match[1])
    need(policy.parent==OWNER,'unexpected_german_policy_path')
    rules = trusted(policy,65_536)
    need(hashlib.sha256(rules).hexdigest()==digest[1],'unverified_german_policy')
    key_path = '/var/lib/mnebydns/acme-by-owner-pilot-v1/install/privkey.pem'
    credential = prop('mnebydns-by-dot.service','LoadCredential')
    paths = re.findall(r'by-key:(/[^ ;}]+)',credential)
    if paths:
        key_path=paths[0]
    else:
        original_unit=trusted(ROOT/'mnebydns-by-dot.service',10000).decode()
        found=re.search(r'^LoadCredential=by-key:(/[^ \n]+)$',original_unit,re.M)
        need(found,'existing_german_tls_missing')
        key_path=found[1]
    need(Path(key_path).is_file() and not Path(key_path).is_symlink(),'existing_german_key_missing')
    print('BY_DNS_DE_STAGE=TLS_AND_POLICY_VERIFIED',flush=True)
    node = OWNER/'source/.by-node22'
    need(run(str(node),'--version').strip()==b'v22.16.0','existing_node_changed')
    for _ in range(12):
        if f'127.0.0.1:{METER_PORT}' in run('ss','-H','-ltn','sport = :'+str(METER_PORT)).decode():
            break
        time.sleep(1)
    else:
        raise Blocked('encrypted_meter_transport_not_ready')
    print('BY_DNS_DE_STAGE=LOOPBACK_METER_PRESENT',flush=True)
    DE_ROOT.mkdir(mode=0o755,exist_ok=True)
    need(not DE_ROOT.is_symlink() and DE_ROOT.stat().st_uid==0,'untrusted_de_dir')
    # The protected deployment umask applies at mkdir. The unprivileged
    # dynamic service needs to traverse the code directory, while the
    # PostgreSQL DSN stays a root-only systemd credential.
    DE_ROOT.chmod(0o755)
    immutable(DE_ROOT/'meter.dsn',trusted(stage/'meter.dsn',256))
    need(stat.S_IMODE((DE_ROOT/'meter.dsn').stat().st_mode)==0o600,'meter_credential_mode_drift')
    immutable(DE_ROOT/'policy.json',rules,0o644)
    version = trusted(stage/'source.sha',100).decode().strip()
    need(re.fullmatch(r'[a-f0-9]{40}',version),'unverified_source_revision')
    source = DE_ROOT/version
    if not source.exists():
        target = Path(tempfile.mkdtemp(prefix='.source-',dir=DE_ROOT))
        try:
            run('tar','-xzf',str(stage/'source.tgz'),'-C',str(target),
                '--no-same-owner','--no-same-permissions',timeout=55)
            target.chmod(0o755)
            need((target/'node_modules/pg/package.json').is_file(),'meter_dependency_missing')
            os.rename(target,source)
        finally:
            if target.exists(): shutil.rmtree(target)
    need(source.is_dir() and not source.is_symlink() and source.stat().st_uid==0,
         'german_release_source_unsafe')
    # The source contains only reviewed application code and public npm
    # dependencies. The credential is outside it and remains root-only.
    run('chmod','-R','a+rX',str(source))
    print('BY_DNS_DE_STAGE=SOURCE_READABLE_BY_SERVICE',flush=True)
    wrapper = DE_ROOT/'start'
    immutable(wrapper,(f'#!/bin/sh\nset -eu\n'
        'export MNEBYDNS_BY_TLS_KEY_FILE="$CREDENTIALS_DIRECTORY/tls-key"\n'
        'export MNEBYDNS_BY_METER_DSN_FILE="$CREDENTIALS_DIRECTORY/meter-dsn"\n'
        f'exec {node} --experimental-strip-types {source}/apps/service/src/belarus-personal-dot-customer.ts\n').encode(),0o755)
    immutable(ROOT/DE_SERVICE,f"""[Unit]
Description=Paid Belarus Smart DNS German DoT resolver
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
DynamicUser=yes
ExecStart={wrapper}
LoadCredential=tls-key:{key_path}
LoadCredential=meter-dsn:{DE_ROOT}/meter.dsn
Environment=MNEBYVPN_ENV=production
Environment=MNEBYDNS_BY_DE_BACKEND_ENABLED=yes
Environment=MNEBYDNS_BY_PRIVATE_PORT={DE_PORT}
Environment=MNEBYDNS_BY_TLS_CERT_FILE={OWNER}/cert.pem
Environment=MNEBYDNS_BY_VERIFIED_INGRESS_IPV4={DE}
Environment=MNEBYDNS_BY_ORIGIN_DOT_IPV4=9.9.9.9
Environment=MNEBYDNS_BY_ORIGIN_DOT_TLS_NAME=dns.quad9.net
Environment=MNEBYDNS_BY_ROUTE_POLICY_FILE={DE_ROOT}/policy.json
Environment=MNEBYDNS_BY_ROUTE_POLICY_SHA256={digest[1]}
Restart=on-failure
RestartSec=5s
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_UNIX
CapabilityBoundingSet=
UMask=0077

[Install]
WantedBy=multi-user.target
""".encode(),0o644)
    run('systemctl','daemon-reload')
    print('BY_DNS_DE_STAGE=STARTING_SCOPED_SERVICE',flush=True)
    try:
        run('systemctl','enable','--now',DE_SERVICE,timeout=35)
    except subprocess.CalledProcessError:
        info=run('journalctl','-u',DE_SERVICE,'-n','16','--no-pager','-o','cat').decode(errors='replace')
        reasons={'Failed to set up credentials':'credential_setup',
                 'Failed at step USER':'dynamic_user',
                 'Failed at step EXEC':'service_executable',
                 'could not be found':'missing_unit_dependency'}
        print('BY_DNS_DE_SERVICE_FAILURE='+next((v for k,v in reasons.items() if k in info),'systemd_start'),
              flush=True)
        raise
    print('BY_DNS_DE_STAGE=SCOPED_SERVICE_STARTED',flush=True)
    for _ in range(10):
        if active(DE_SERVICE) and f'127.0.0.1:{DE_PORT}' in run('ss','-H','-ltn','sport = :'+str(DE_PORT)).decode():
            break
        time.sleep(1)
    else:
        raise Blocked('paid_german_listener_not_ready')

    print('BY_DNS_DE_STAGE=REGISTERING_SNI_ALIAS',flush=True)
    original = trusted(NGINX,100000)
    text = original.decode()
    alias = f'    "~^by-[a-z0-9]{{12}}[.]by[.]mnebyvpn[.]site$" 127.0.0.1:{DE_PORT};\n'
    if alias not in text:
        owner = list(re.finditer(r'^.*"~\^\[a-z0-9\]\{12\}\[\.\]by\[\.\]mnebyvpn\[\.\]site\$".*\n',text,re.M))
        need(len(owner)==1 and 'map $ssl_preread_server_name $personal_dot_target' in text,
             'existing_german_sni_mapping_changed')
        result=(text[:owner[0].start()]+alias+text[owner[0].start():]).encode()
        candidate=DE_ROOT/'candidate.nginx'
        backup=DE_ROOT/'before.nginx'
        immutable(backup,original)
        write(candidate,result,0o644)
        run('nginx','-t','-c',str(candidate))
        need(trusted(NGINX,100000)==original,'german_sni_changed_concurrently')
        try:
            write(NGINX,result,stat.S_IMODE(NGINX.stat().st_mode))
            run('nginx','-s','reload','-c',str(NGINX))
        except BaseException:
            write(NGINX,original,stat.S_IMODE(NGINX.stat().st_mode))
            run('nginx','-s','reload','-c',str(NGINX))
            raise
    print('BY_DNS_DE=PAID_LISTENER_READY',flush=True)


def install_fi(stage):
    on_host(FI)
    old=Path(prop(FI_SERVICE,'WorkingDirectory'))
    override=trusted(FI_OVERRIDE,4096)
    marker=b'fi-dns-belarus-customer-v1\n'
    if old==FI_ROOT:
        need(active(FI_SERVICE),'retained_finnish_alias_not_ready')
        immutable(FI_MARKER,marker)
        run('systemctl','start',FI_SOCKET,timeout=35)
        need(active(FI_SOCKET),'finnish_public_dot_socket_inactive')
        print('BY_DNS_FI=PAID_LISTENER_READY',flush=True)
        return
    need(re.fullmatch(r'/opt/mnebyvpn-fi-dns-customers-v(?:1|2-[a-f0-9]{12})',str(old)),
         'unexpected_finnish_runtime')
    need(active(FI_SERVICE) and active(FI_SOCKET),'existing_finnish_dns_unavailable')
    need(trusted(FI_STATE/'customer-dataplane.enable',64)==b'fi-dns-customer-v1\n',
         'finnish_customer_gate_closed')
    need(override.count(bytes(old))==2 and b'ExecStart=/usr/bin/python3 ' in override,
         'unexpected_finnish_service_override')
    if not FI_ROOT.exists():
        target=Path(tempfile.mkdtemp(prefix='.mnebyvpn-fi-dns-by-',dir='/opt'))
        try:
            for path in old.glob('*.py'):
                immutable(target/path.name,trusted(path,250000))
            for name in ('fi_dns_signed_grants.py','fi_dns_customer_policy.py'):
                content=trusted(stage/name,250000)
                need(b'fi.dns.mnebyvpn.site' not in content and br'fi\.dns\.mnebyvpn\.site' not in content,
                     'unbuilt_finnish_hostname')
                write(target/name,content)
            run('/usr/bin/python3','-m','compileall','-q',str(target))
            os.rename(target,FI_ROOT)
        finally:
            if target.exists(): shutil.rmtree(target)
    for name in ('fi_dns_signed_grants.py','fi_dns_customer_policy.py'):
        need(trusted(FI_ROOT/name)==trusted(stage/name,250000),'retained_finnish_module_drift')
    backup=FI_ROOT/'before.conf'
    immutable(backup,override)
    immutable(FI_MARKER,marker)
    try:
        need(trusted(FI_OVERRIDE,4096)==override,'finnish_override_changed_concurrently')
        write(FI_OVERRIDE,override.replace(bytes(old),bytes(FI_ROOT)),stat.S_IMODE(FI_OVERRIDE.stat().st_mode))
        run('systemctl','daemon-reload')
        run('systemctl','restart',FI_SERVICE,timeout=48)
        for _ in range(25):
            if active(FI_SERVICE) and '127.0.0.1:18854' in run('ss','-H','-ltn','sport = :18854').decode():
                break
            time.sleep(1)
        else:
            raise Blocked('finnish_alias_listener_not_ready')
        # BindsTo normally stops the existing public socket when replacing
        # its resolver. Restore that committed listener after loopback health.
        run('systemctl','start',FI_SOCKET,timeout=35)
        need(active(FI_SOCKET),'finnish_public_dot_socket_inactive')
    except BaseException:
        write(FI_OVERRIDE,override,stat.S_IMODE(FI_OVERRIDE.stat().st_mode))
        FI_MARKER.unlink(missing_ok=True)
        run('systemctl','daemon-reload')
        run('systemctl','restart',FI_SERVICE,timeout=48)
        run('systemctl','start',FI_SOCKET,timeout=35)
        raise
    print('BY_DNS_FI=PAID_LISTENER_READY',flush=True)


def disable_de(_stage):
    on_host(DE)
    target=trusted(NGINX,100000)
    candidate=trusted(DE_ROOT/'candidate.nginx',100000)
    original=trusted(DE_ROOT/'before.nginx',100000)
    if target!=original:
        need(target==candidate,'german_sni_changed_concurrently')
        run('nginx','-t','-c',str(DE_ROOT/'before.nginx'))
        write(NGINX,original,stat.S_IMODE(NGINX.stat().st_mode))
        run('nginx','-s','reload','-c',str(NGINX))
    print('BY_DNS_DE=ALIAS_DISABLED',flush=True)


def disable_fi(_stage):
    on_host(FI)
    need(trusted(FI_MARKER,64)==b'fi-dns-belarus-customer-v1\n','unexpected_finnish_alias_marker')
    FI_MARKER.unlink()
    print('BY_DNS_FI=ALIAS_DISABLED',flush=True)


def resume_de(_stage):
    on_host(DE)
    need(active(DE_SERVICE) and active('mnebydns-personal-sni-stream.service'),
         'verified_german_service_inactive')
    current=trusted(NGINX,100000)
    prepared=trusted(DE_ROOT/'candidate.nginx',100000)
    base=trusted(DE_ROOT/'before.nginx',100000)
    alias=f'    "~^by-[a-z0-9]{{12}}[.]by[.]mnebyvpn[.]site$" 127.0.0.1:{DE_PORT};\n'.encode()
    need(prepared.count(alias)==1 and prepared.replace(alias,b'')==base,
         'tested_german_mapping_drift')
    need(current in (base,prepared),'german_sni_changed_concurrently')
    run('nginx','-t','-c',str(DE_ROOT/'candidate.nginx'))
    if current!=prepared:
        mode=stat.S_IMODE(NGINX.stat().st_mode)
        try:
            write(NGINX,prepared,mode)
            run('nginx','-s','reload','-c',str(NGINX))
        except BaseException:
            write(NGINX,current,mode)
            run('nginx','-s','reload','-c',str(NGINX))
            raise
    print('BY_DNS_DE=VERIFIED_PAID_ROUTE_RESTORED',flush=True)


def retire_fixture(_stage):
    on_host(CONTROLLER)
    # This provider name is used only by the release canary. Preserve any
    # accounting or provisioning records linked by production background jobs.
    safe_filter = """o.provider='by_dns_release_canary' AND o.product='smart_dns'
        AND o.amount_minor=0 AND o.created_at>timestamptz '2026-12-09 15:20:00 UTC'
        AND a.telegram_user_id IS NULL
        AND NOT EXISTS(SELECT 1 FROM public.verified_payment_events v WHERE v.order_id=o.id)"""
    need(sql(f"""BEGIN;
      CREATE TEMP TABLE closed_by_fixture ON COMMIT DROP AS
      SELECT e.id AS entitlement_id,o.id AS order_id FROM public.orders o
      JOIN public.accounts a ON a.id=o.account_id
      JOIN public.entitlements e ON e.source_order_id=o.id AND e.account_id=a.id
      WHERE {safe_filter} AND e.product='smart_dns';
      UPDATE public.entitlements e SET state='CANCELLED'
        FROM closed_by_fixture g WHERE e.id=g.entitlement_id AND e.state='ACTIVE';
      UPDATE public.orders o SET state='CANCELLED'
        FROM closed_by_fixture g WHERE o.id=g.order_id AND o.state='PAID';
      UPDATE public.personal_dns_credentials c SET revoked_at=COALESCE(c.revoked_at,clock_timestamp())
        FROM closed_by_fixture g WHERE c.entitlement_id=g.entitlement_id;
      UPDATE public.fi_dns_regional_credentials c SET revoked_at=COALESCE(c.revoked_at,clock_timestamp())
        FROM closed_by_fixture g WHERE c.entitlement_id=g.entitlement_id;
      SELECT CASE WHEN count(*)>=1 THEN 'CANCELLED' ELSE 'NOT_FOUND' END FROM closed_by_fixture;
      COMMIT;""")=='CANCELLED','expired_synthetic_fixture_not_retired')
    print('BY_DNS_CONTROLLER=SYNTHETIC_ORDER_CANCELLED',flush=True)


if __name__=='__main__':
    os.umask(0o077)
    try:
        need(len(sys.argv)==3 and sys.argv[1] in ('controller','de-transport','start-transport','de','fi','disable-de','disable-fi','resume-de','retire-fixture'),'invalid_stage_mode')
        stage=Path(sys.argv[2])
        need(stage.resolve()==stage and stage.parent==Path('/run') and
             re.fullmatch(r'by-customer-dns-[0-9]+-[0-9]+',stage.name),'invalid_stage_path')
        with open('/run/lock/mnebyvpn-by-customer-dns.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            {'controller':install_controller,'de-transport':install_de_transport,
             'start-transport':start_transport,'de':install_de,'fi':install_fi,'disable-de':disable_de,'disable-fi':disable_fi,
             'resume-de':resume_de,'retire-fixture':retire_fixture}[sys.argv[1]](stage)
    except (OSError,ValueError,TypeError,subprocess.SubprocessError) as error:
        label=str(error) if isinstance(error,Blocked) else type(error).__name__
        if isinstance(error,subprocess.CalledProcessError):
            binary=Path(error.cmd[0]).name
            if re.fullmatch(r'[A-Za-z0-9._-]+',binary):
                label+='_'+binary
        print('BY_DNS_INSTALL_BLOCKED='+label,file=sys.stderr)
        sys.exit(2)

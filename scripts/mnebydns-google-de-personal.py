#!/usr/bin/env python3
"""Update the live DE personal DNS policy while preserving its container settings."""
import fcntl
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time

SERVICE = 'mnebydns-personal-dot-private'
POLICY_KEY = 'MNEBYDNS_PERSONAL_DOT_ROUTE_POLICY_FILE'
HASH_KEY = 'MNEBYDNS_PERSONAL_DOT_ROUTE_POLICY_SHA256'
MOUNT = '/run/mnebydns-personal'
WORK_ROOT = Path('/var/lib/mnebydns-google-de-refresh')
DOMAIN = re.compile(r'(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+')
ID = re.compile(r'[a-f0-9]{64}')


class Engine(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


def engine(method, path, body=None, expected=(200,)):
    client = Engine('localhost', timeout=28)
    try:
        payload = None if body is None else json.dumps(body)
        client.request(method, path, body=payload, headers={'Content-Type': 'application/json'})
        res = client.getresponse()
        raw = res.read(2_000_001)
        if res.status not in expected or len(raw) > 2_000_000:
            raise RuntimeError('docker_api_' + str(res.status))
        return json.loads(raw) if raw and res.status != 404 else None
    finally:
        client.close()


def inspect(name, optional=False):
    return engine('GET', '/containers/' + name + '/json', expected=(200, 404) if optional else (200,))


def docker(*args, timeout=30):
    p = subprocess.run(['docker', *args], capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError('docker_' + args[0] + '_failed')


def records(config):
    rows = [item.split('=', 1) for item in config['Env']]
    if any(len(row) != 2 for row in rows) or len({row[0] for row in rows}) != len(rows):
        raise RuntimeError('invalid_container_environment')
    return dict(rows)


def mounts(container):
    return sorted(container['Mounts'], key=lambda item: item['Destination'])


def extend(raw, names):
    existing = json.loads(raw)
    if (not isinstance(existing, list) or not existing or
            any(not isinstance(name, str) or len(name) > 253 or not DOMAIN.fullmatch(name) for name in existing)):
        raise RuntimeError('invalid_existing_policy')
    if (not 1 <= len(names) <= 41 or names != sorted(set(names)) or 'flow.google' not in names or
            any(not DOMAIN.fullmatch(name) or name.startswith('*.') or len(name) > 253 for name in names)):
        raise RuntimeError('invalid_source_policy')
    suffix = tuple('.' + name[2:] for name in existing if name.startswith('*.'))
    added = [name for name in names if name not in existing and not name.endswith(suffix)]
    return (json.dumps(existing + added, separators=(',', ':')) + '\n').encode(), added


def full_policy(raw, source):
    """Replace (not union) with an authenticated, canonical shared snapshot."""
    existing=json.loads(raw)
    rules=source['rules']
    for rows in (existing,rules):
        if (not isinstance(rows,list) or not 1<=len(rows)<=30000 or
                any(not isinstance(n,str) or len(n)>253 or not DOMAIN.fullmatch(n) for n in rows)):
            raise RuntimeError('invalid_shared_rules')
    if len(rules)<500 or rules!=sorted(set(rules)):
        raise RuntimeError('incomplete_shared_rules')
    if not re.fullmatch(r'[a-f0-9]{64}',source['core_sha256']):
        raise RuntimeError('invalid_shared_source_digest')
    desired=(json.dumps(rules,separators=(',',':'),ensure_ascii=True)+'\n').encode()
    if sha256(desired).hexdigest()!=source['policy_sha256']:
        raise RuntimeError('shared_policy_digest_mismatch')
    current=set(existing); target=set(rules)
    # Scope is the confirmed source, including intentional removals.
    return desired, sorted(target-current), sorted(current-target)


def health(env):
    dns_port = int(env['MNEBYDNS_PERSONAL_DOT_PORT'])
    health_port = int(env['MNEBYDNS_PERSONAL_DOT_HEALTH_PORT'])
    ip = env['MNEBYDNS_PERSONAL_DOT_BIND_IP']
    if not (1024 <= dns_port <= 65535 and 1024 <= health_port <= 65535 and ip in {'10.66.77.2', '127.0.0.1'}):
        raise RuntimeError('unexpected_personal_ports')
    for _ in range(17):
        try:
            client = http.client.HTTPConnection('127.0.0.1', health_port, timeout=2)
            try:
                client.request('GET', '/readyz')
                if client.getresponse().status != 200:
                    raise RuntimeError('de_personal_not_ready')
            finally:
                client.close()
            with socket.create_connection((ip, dns_port), timeout=4) as conn:
                with ssl.create_default_context().wrap_socket(conn, server_hostname='aaaaaaaaaaaa.dns.mnebyvpn.site'):
                    return
        except (OSError, RuntimeError):
            time.sleep(1)
    raise RuntimeError('de_personal_not_ready')


def pinned(name):
    if not ID.fullmatch(name):
        raise RuntimeError('docker_id_not_pinned')
    return name


def rollback(work):
    if (work / 'committed').exists():
        return
    state = json.loads((work / 'transaction.json').read_text())
    old, new = [pinned(state[key]) for key in ('old', 'new')]
    running = inspect(SERVICE, optional=True)
    before = inspect(old)
    if running and running['Id'] not in {old, new}:
        raise RuntimeError('personal_container_drift')
    if inspect(new, optional=True):
        docker('rm', '-f', new)
    if before['Name'] != '/' + SERVICE:
        docker('rename', old, SERVICE)
    if not before['State']['Running']:
        docker('start', old)
    health(records(inspect(old)['Config']))
    print('GOOGLE_555_DE_ROLLBACK_VERIFIED=true', flush=True)


def refresh(work):
    source = json.loads((work / 'source.json').read_text())
    match = inspect(SERVICE)
    old = pinned(match['Id'])
    config, host_config = match['Config'], match['HostConfig']
    env = records(config)
    if (not match['State']['Running'] or config['User'] != '1001:1001' or
            host_config['NetworkMode'] != 'host' or not host_config['ReadonlyRootfs'] or
            host_config['AutoRemove'] or match.get('Mounts') is None):
        raise RuntimeError('unexpected_personal_container')
    health(env)
    mount = next(x for x in match['Mounts'] if x['Destination'] == MOUNT and x['Type'] == 'bind' and not x['RW'])
    folder = Path(mount['Source']).resolve(strict=True)
    if not folder.is_relative_to('/etc/mnebydns') or folder == Path('/etc/mnebydns'):
        raise RuntimeError('unexpected_personal_mount')
    active = Path(env[POLICY_KEY])
    if active.parent != Path(MOUNT) or not re.fullmatch(r'policy[\w.-]*\.json', active.name):
        raise RuntimeError('unexpected_personal_policy_path')
    path = folder / active.name
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 500000:
        raise RuntimeError('invalid_personal_policy_file')
    previous = path.read_bytes()
    if sha256(previous).hexdigest() != env[HASH_KEY]:
        raise RuntimeError('running_personal_policy_digest_drift')
    full = 'rules' in source
    if full:
        updated, added, removed = full_policy(previous, source)
    else:
        updated, added = extend(previous, source['hosts'])
        removed = []
    if not added and not removed:
        print('SHARED_PERSONAL_NOOP=true' if full else f'GOOGLE_555_DE_PERSONAL=true added=0 total={len(source["hosts"])}', flush=True)
        return
    digest = sha256(updated).hexdigest()
    name = f'policy-shared-{digest}.json' if full else f'policy-google-{digest}.json'
    target = folder / name
    if not target.exists():
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            os.fchown(stream.fileno(), 1001, 1001)
            stream.write(updated)
            stream.flush()
            os.fsync(stream.fileno())
    if target.is_symlink() or target.read_bytes() != updated or target.stat().st_uid != 1001:
        raise RuntimeError('new_personal_policy_drift')
    new_env = dict(env, **{POLICY_KEY: MOUNT + '/' + name, HASH_KEY: digest})
    image = 'sha256:' + pinned(match['Image'].removeprefix('sha256:'))
    data = dict(config, Image=image,
                Env=[f'{key}={value}' for key, value in new_env.items()], HostConfig=host_config)
    tag = work.name
    candidate_name = SERVICE + '-candidate-' + tag
    backup_name = SERVICE + '-prior-' + tag
    response = engine('POST', '/containers/create?name=' + candidate_name, data, (201,))
    new = pinned(response['Id'])
    try:
        candidate = inspect(new)
        for key in ('NetworkMode', 'Binds', 'Mounts', 'ReadonlyRootfs', 'RestartPolicy', 'CapDrop', 'SecurityOpt'):
            if candidate['HostConfig'].get(key) != host_config.get(key):
                raise RuntimeError('personal_container_clone_drift')
        if records(candidate['Config']) != new_env or candidate['Image'] != match['Image']:
            raise RuntimeError('personal_candidate_config_drift')
        if mounts(candidate) != mounts(match):
            raise RuntimeError('personal_candidate_mounts_drift')
        (work / 'transaction.json').write_text(json.dumps({'old': old, 'new': new}))
        unit = 'mnebydns-google-de-' + tag
        subprocess.run(['systemd-run', '--quiet', '--unit=' + unit, '--on-active=5min',
                        sys.executable, '-B', __file__, 'rollback', str(work)], check=True, timeout=15)
    except Exception:
        docker('rm', new)
        raise
    try:
        docker('stop', '-t', '8', old)
        docker('rename', old, backup_name)
        docker('rename', new, SERVICE)
        docker('start', new)
        health(new_env)
        actual=inspect(SERVICE)
        if actual['Id'] != new or records(actual['Config']) != new_env:
            raise RuntimeError('personal_container_postcheck_drift')
        (work / 'committed').touch(exist_ok=False)
    except Exception:
        rollback(work)
        raise
    subprocess.run(['systemctl', 'stop', unit + '.timer'], check=True, timeout=15)
    if full:
        print(f'SHARED_PERSONAL_COMMITTED=true added={len(added)} removed={len(removed)} total={len(source["rules"])}',flush=True)
    else:
        print(f'GOOGLE_555_DE_PERSONAL=true added={len(added)} total={len(source["hosts"])}', flush=True)


def main():
    global SERVICE
    if os.geteuid() != 0 or len(sys.argv) != 3:
        raise RuntimeError('invalid_de_refresh_command')
    work = Path(sys.argv[2])
    if (work.parent != WORK_ROOT or not re.fullmatch(r'[0-9]+-[0-9]+(?:-legacy)?', work.name) or work.is_symlink() or
            not work.is_dir() or work.stat().st_uid != 0 or work.stat().st_mode & 0o077):
        raise RuntimeError('invalid_de_refresh_work')
    if (work/'source.json').is_file():
        source=json.loads((work/'source.json').read_text())
        if 'rules' in source:
            service=source.get('service',SERVICE)
            if service not in ('mnebydns-personal-dot-private','mnebydns-personal-dot'):
                raise RuntimeError('unapproved_personal_service')
            if work.name.endswith('-legacy') != (service=='mnebydns-personal-dot'):
                raise RuntimeError('personal_service_work_mismatch')
            SERVICE=service
    with (WORK_ROOT / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        {'refresh': refresh, 'rollback': rollback}[sys.argv[1]](work)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, StopIteration, subprocess.SubprocessError) as exc:
        label = str(exc) if re.fullmatch(r'[a-z0-9_]+', str(exc)) else type(exc).__name__
        print('GOOGLE_555_DE_PERSONAL_BLOCKED=' + label, file=sys.stderr)
        raise SystemExit(2) from None

#!/usr/bin/env python3
"""Apply the owner-approved exact Google audit delta as one guarded release."""

import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

SCRIPTS = Path(__file__).resolve().parent
MANIFEST = SCRIPTS.parent / 'data/mnebydns-google-555-approved-hosts.txt'
spec = importlib.util.spec_from_file_location('bulk', SCRIPTS / 'mnebydns-bulk-deploy-20261112.py')
if spec is None or spec.loader is None:
    raise RuntimeError('Bulk release unavailable')
bulk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bulk)
owner = bulk.owner
renderer = bulk.renderer

# Run on DE, where the pinned address will actually serve the fallback SNI.
ORIGINS = '''
from concurrent.futures import ThreadPoolExecutor
import json, runpy, socket, sys
probe = runpy.run_path(sys.argv[1])['origin_ip']
def origin(name):
    try:
        return name, probe(name)
    except socket.gaierror:
        return name, 'NO_IPV4'
    except ValueError:
        return name, 'INVALID_ORIGIN'
    except (OSError, RuntimeError):
        return name, 'ORIGIN_TLS_UNVERIFIED'
with ThreadPoolExecutor(max_workers=10) as pool:
    print(json.dumps(dict(pool.map(origin, sys.argv[2:]))))
'''


def inventory():
    hosts = MANIFEST.read_text().splitlines()
    if not 1 <= len(hosts) <= 40 or hosts != sorted(set(hosts)):
        raise ValueError('Approved inventory must contain up to 40 unique sorted exact names')
    return [renderer.validate_domain(host) for host in hosts]


def new_approvals(hosts):
    root = MANIFEST.parent.parent
    path = MANIFEST.relative_to(root).as_posix()
    previous = subprocess.check_output(['git', 'show', f'HEAD^:{path}'], cwd=root, text=True)
    old_hosts = set(previous.splitlines())
    return [host for host in hosts if host not in old_hosts]


def emit(status, **fields):
    print('GOOGLE_555 ' + json.dumps({'status': status, **fields}, sort_keys=True), flush=True)


def stage_queue(hosts):
    quoted = ','.join(f"('{host}','Google coverage #555','PENDING')" for host in hosts)
    owner.sql('INSERT INTO dns_admin_domains (domain,product,status) VALUES ' + quoted +
              ' ON CONFLICT (domain) DO NOTHING')
    names = ','.join(f"'{host}'" for host in hosts)
    rows = owner.sql("SELECT domain||'|'||status||'|'||revision FROM dns_admin_domains "
                     f'WHERE domain IN ({names})')
    states = {}
    for line in rows.splitlines():
        name, status, revision = line.split('|')
        if name not in hosts or name in states or not re.fullmatch(r'[1-9][0-9]{0,14}', revision):
            raise RuntimeError('Invalid DB result for approved hosts')
        states[name] = (status, revision)
    if set(states) != set(hosts):
        raise RuntimeError('Missing approved DB entries')
    return states


def plan(hosts, states, origins, core, nginx):
    current_core, current_nginx = core, nginx
    selected = []
    for host in hosts:
        state, revision = states[host]
        if state in {'ACTIVE', 'COVERED'}:
            emit('EXISTING_DB_ROUTE', host=host, state=state)
            continue
        if state not in {'PENDING', 'FAILED'}:
            emit('EXISTING_OWNER_STATE', host=host, state=state)
            continue
        origin = origins[host]
        if origin in {'NO_IPV4', 'INVALID_ORIGIN', 'ORIGIN_TLS_UNVERIFIED'}:
            emit(origin, host=host)
            continue
        ip = renderer.validated_public_ip(origin)
        try:
            next_core = renderer.core_add(current_core, host)
            next_nginx = renderer.nginx_add(current_nginx, host, ip)
        except ValueError as exc:
            emit('EXISTING_RULE_CHECK', host=host, reason=str(exc))
            continue
        current_core, current_nginx = next_core, next_nginx
        selected.append((host, ip))
    return selected, {
        'eligible': len(selected), 'no_live_mutations': True,
        'source_sha256': {'core': bulk.sha(core), 'nginx': bulk.sha(nginx)},
        'target_sha256': {'core': bulk.sha(current_core), 'nginx': bulk.sha(current_nginx)},
    }


def verify(selected, *, committed=False, regional=False):
    hosts = [host for host, _ in selected]
    owner.oracle_canary_check(hosts[0], True)
    with ThreadPoolExecutor(max_workers=10) as pool:
        dns = dict(pool.map(bulk.validate_dns_one, hosts))
    def probe(names):
        payload = base64.b64encode(json.dumps(names).encode()).decode()
        command = shlex.join(['python3', '-c', bulk.RU_HTTPS, payload, owner.RU])
        rows = json.loads(owner.ssh('ru', command, 245 if regional else 110))
        if len(rows) != len(names) or {x['host'] for x in rows} != set(names):
            raise RuntimeError('Missing or duplicate public probe results')
        return {row['host']: row for row in rows}

    outcomes = probe(hosts)
    retry = [item['host'] for item in outcomes.values() if item['error'] == 'HTTP:TimeoutError']
    if retry:
        outcomes.update(probe(retry))
    failures = []
    for item in outcomes.values():
        host = item['host']
        http = item['error'] is None and isinstance(item['status'], int)
        # The HTTP phase is entered after CA/TLS verification. For an
        # already committed route, a delayed body/response is reported
        # independently from a route failure.
        tls_only = committed and item['error'] == 'HTTP:TimeoutError'
        ok = dns[host] == 'PASS' and (http or tls_only)
        emit('CANARY_TLS_ONLY' if ok and tls_only else 'CANARY_PASS' if ok else 'CANARY_FAILED', host=host,
             dns=dns[host], http=item['status'], error=item['error'])
        if not ok:
            failures.append(host)
    if failures:
        raise RuntimeError('Public DNS/TLS verification failed: ' + ', '.join(failures))


def finalize(selected, states):
    values = ','.join(f"('{h}','{ip}',{states[h][1]})" for h, ip in selected)
    owner.sql("DO $release$ DECLARE modified integer; BEGIN "
              "UPDATE dns_admin_domains d SET status='ACTIVE', revision=d.revision+1, "
              "verified_origin_ip=v.ip::inet, applied_at=now(), confirmed_at=now(), "
              "updated_at=now(), last_error_code=NULL, canary_run_id=NULL, canary_expires_at=NULL "
              f'FROM (VALUES {values}) AS v(host,ip,expected_revision) '
              "WHERE d.domain=v.host AND d.revision=v.expected_revision AND d.status IN ('PENDING','FAILED'); "
              f"GET DIAGNOSTICS modified=ROW_COUNT; IF modified<>{len(selected)} "
              "THEN RAISE EXCEPTION 'GOOGLE_555_DB_CAS_LOST'; END IF; END $release$;")


def committed_routes(hosts, states, core, nginx):
    selected = []
    for host in hosts:
        tag = renderer.mark(host)
        marker = rf'(?m)^[ \t]*# BEGIN {re.escape(tag)}[ \t]*\n(.*?)^[ \t]*# END {re.escape(tag)}[ \t]*$'
        dns = re.findall(marker, core, re.S)
        sni = re.findall(marker, nginx, re.S)
        if not dns and not sni:
            continue
        if len(dns) != 1 or len(sni) != 1 or len(re.findall(r'(?m)^\s*template IN ', dns[0])) != 5:
            raise RuntimeError('Inconsistent committed owner marker: ' + host)
        matches = re.findall(rf'(?m)^[ \t]*{re.escape(host)}[ \t]+([\d.]+):443;[ \t]*$', sni[0])
        if len(matches) != 1:
            raise RuntimeError('Invalid committed upstream: ' + host)
        ip = renderer.validated_public_ip(matches[0])
        if states[host][0] in {'PENDING', 'FAILED'}:
            selected.append((host, ip))
    return selected


def finalize_verified(selected, states, hosts):
    try:
        finalize(selected, states)
    except RuntimeError:
        # The DB may commit before its SSH response reaches the runner.
        current = stage_queue(hosts)
        if not all(current[h] == ('ACTIVE', str(int(states[h][1]) + 1)) for h, _ in selected):
            emit('DB_RECONCILIATION_REQUIRED', run=owner.RUNID)
            raise
    for host, _ in selected:
        emit('ACTIVE', host=host)


def regional_search_inventory():
    hosts = MANIFEST.with_name('mnebydns-google-regional-search.txt').read_text().splitlines()
    if (len(hosts) != 183 or hosts != sorted(set(hosts)) or
            any(not re.fullmatch(r'www[.]google[.](?:cat|(?:(?:co|com)[.])?[a-z]{2})', host) for host in hosts)):
        raise ValueError('Regional search inventory must match the 183 exact Google names from the audit')
    return hosts


def release(*, regional_source=None):
    regional = regional_source is not None
    authorized_ref = 'refs/heads/ops/personal-dns-core-20261202' if regional else 'refs/heads/main'
    if (os.environ.get('GITHUB_EVENT_NAME') != 'push' or
            os.environ.get('GITHUB_REF') != authorized_ref or
            not re.fullmatch(r'[1-9][0-9]{8,12}', owner.RUNID)):
        raise RuntimeError('Google batch requires a reviewed main push')
    approved = regional_search_inventory() if regional else inventory()
    added = [] if regional else new_approvals(approved)
    hosts = added or approved
    bulk.batch.ensure_quiet()
    states = stage_queue(hosts)
    emit('APPROVED_QUEUE_SAVED', count=len(states))
    core = bulk.plan.read_exact_remote('de', '/opt/mnebydns-dot/Corefile')
    nginx = bulk.plan.read_exact_remote('de', '/etc/nginx/nginx.conf')
    committed = committed_routes(hosts, states, core, nginx)
    if committed:
        verify(committed, committed=True, regional=regional)
        bulk.batch.ensure_quiet()
        if (bulk.plan.read_exact_remote('de', '/opt/mnebydns-dot/Corefile') != core or
                bulk.plan.read_exact_remote('de', '/etc/nginx/nginx.conf') != nginx):
            raise RuntimeError('Committed config changed during verification')
        finalize_verified(committed, states, hosts)
        emit('COMMITTED_STATUS_RECONCILED', count=len(committed))
        states = stage_queue(hosts)
    owner.transfer_to_de()
    origin_command = shlex.join(['python3', '-c', ORIGINS,
                                 owner.WORK + '/' + owner.RENDER.name, *hosts])
    origins = json.loads(owner.ssh('de', origin_command, 165 if regional else 135))
    if set(origins) != set(hosts):
        raise RuntimeError('Incomplete DE origin preflight')
    selected, summary = plan(hosts, states, origins, core, nginx)
    if not selected:
        emit('NO_NEW_ELIGIBLE_ROUTES', approved=len(hosts))
        if added and any(states[host][0] not in {'ACTIVE', 'COVERED'} for host in added):
            raise RuntimeError('New Google route remains queued pending origin or route verification')
        if regional:
            write_regional_source(regional_source, hosts)
        return
    emit('PREFLIGHT_READY', eligible=len(selected), approved=len(hosts))
    bulk.batch.ensure_quiet()
    try:
        _, base, _ = bulk.stage_and_verify(selected, summary, prepared_work=True)
        verify(selected, regional=regional)
        if stage_queue(hosts) != states:
            raise RuntimeError('Owner queue changed during canary')
        confirmation = owner.ssh('de', shlex.join(['bash', base + '/confirm.sh', base]), 80)
        if not any(marker in confirmation for marker in (
            'owner_domain_confirmed_stable=true', 'owner_domain_already_confirmed=true',
        )):
            raise RuntimeError('Stable confirmation missing')
        owner.verified_live_confirmed(owner.RUNID)
    except Exception:
        if owner.is_confirmed(owner.RUNID):
            emit('CHECKPOINT_CONFIRMATION_REQUIRES_RECONCILIATION', run=owner.RUNID)
        else:
            owner.rollback_or_unchanged(owner.RUNID)
            if not owner.live_checkpoint_unchanged():
                raise RuntimeError('Google batch rollback unverified')
            emit('ROLLBACK_VERIFIED', run=owner.RUNID)
        raise
    finalize_verified(selected, states, hosts)
    emit('SHARED_DE_DEPLOYED', count=len(selected), approved=len(hosts))
    if regional:
        write_regional_source(regional_source, hosts)


def write_regional_source(path, hosts):
    if not owner.live_checkpoint_unchanged():
        raise RuntimeError('Shared route state changed before regional sync')
    core = bulk.plan.read_exact_remote('de', '/opt/mnebydns-dot/Corefile')
    nginx = bulk.plan.read_exact_remote('de', '/etc/nginx/nginx.conf')
    confirmed = [host for host, _ in committed_routes(
        hosts, dict.fromkeys(hosts, ('PENDING','1')), core, nginx)]
    if not confirmed:
        raise RuntimeError('No verified regional search routes available for sync')
    path.write_text(json.dumps({'hosts': confirmed, 'core_sha256': bulk.sha(core),
                               'regional_search': True}) + '\n')
    emit('REGIONAL_VERIFIED_SOURCE', count=len(confirmed), missing=sorted(set(hosts)-set(confirmed)))


if __name__ == '__main__':
    if sys.argv[1:] == ['self-test']:
        print('GOOGLE_555_APPROVED_HOSTS=' + str(len(inventory())))
        compile(ORIGINS, '<DE origin probe>', 'exec')
    elif sys.argv[1:] == ['regional-self-test']:
        print('Regional Google search hosts:', len(regional_search_inventory()))
    elif len(sys.argv) == 3 and sys.argv[1] == 'regional-search':
        release(regional_source=Path(sys.argv[2]))
    elif sys.argv[1:] == ['run']:
        release()
    else:
        raise SystemExit('usage: mnebydns-owner-google-approved.py self-test|run')

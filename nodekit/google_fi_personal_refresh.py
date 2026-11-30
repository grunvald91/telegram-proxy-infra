#!/usr/bin/env python3
"""Refresh the live FI route bundle with exact names verified against shared DE."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time

from fi_dns_ssh_stage import command, host, immutable, private_dir, read, require
from fi_routed_runtime import atomic_snapshot, country_corefile
from fi_shared_routes import FI, covered, hostname, render_core, render_nginx
from google_flow_route_audit import RR, dns_probe, wire_query

STATE = Path('/var/lib/mnebyvpn-nodekit/fi-test-01/dns-auth')
BUNDLE = ('policy.json', 'Corefile', 'nginx.conf')
FILES = tuple(STATE / 'shared-routes' / x for x in (*BUNDLE, 'manifest.json')) + (
    STATE / 'CountryRoutedCorefile', STATE / 'RoutedNginxV2.conf')
DNS = 'mnebyvpn-fi-dns-country.service'
SNI = 'mnebyvpn-fi-sni-routed-v3.service'
GUARD = 'mnebyvpn-fi-sni-egress-guard.service'
SOCKETS = ('mnebyvpn-fi-public-dot.socket', 'mnebyvpn-fi-public-https.socket')
CONNECTION = ('127.0.0.1', 8853, 'aaaaaaaaaaaa.fi.mnebyvpn.site')


def checksum(data):
    return sha256(data).hexdigest()


def generate(before, base, source):
    p, core, nginx, raw, country, deployed_nginx = before
    old, manifest = json.loads(p), json.loads(raw)
    require(manifest['config_sha256'] == dict(zip(BUNDLE, map(checksum, before[:3]))), 'live_bundle_checksum')
    require(manifest['local_canary_verified'] is True and manifest['public_activation'] is False,
            'live_bundle_marker')
    require(render_core(old, base).encode() == core and render_nginx(old).encode() == nginx, 'live_bundle_renderer')
    old_origin = country_corefile(core.replace(b'tls://.:18855 {', b'tls://.:8853 {'))
    require(country == old_origin and deployed_nginx == production_nginx(nginx), 'active_fi_config_drift')
    domains = [hostname(x) for x in source['hosts']]
    require(1 <= len(domains) <= 41 and domains == sorted(set(domains)) and 'flow.google' in domains,
            'invalid_source_hosts')
    digest = source['core_sha256']
    require(re.fullmatch(r'[a-f0-9]{64}', digest), 'invalid_source_digest')
    added = [name for name in domains if not covered(old, name)]
    if not added:
        return before, added
    policy = dict(old, exact=sorted(set(old['exact']) | set(added)))
    # Preserve source hash provenance for the installed base and record the
    # reference used for the additive delta in the deployment receipt.
    coredns = render_core(policy, base).encode()
    proxy = render_nginx(policy).encode()
    serialized = (json.dumps(policy, sort_keys=True) + '\n').encode()
    updated = dict(manifest, exact_count=len(policy['exact']),
                   config_sha256=dict(zip(BUNDLE, map(checksum, (serialized, coredns, proxy)))))
    new_manifest = (json.dumps(updated, sort_keys=True) + '\n').encode()
    origin = country_corefile(coredns.replace(b'tls://.:18855 {', b'tls://.:8853 {'))
    return (serialized, coredns, proxy, new_manifest, origin, production_nginx(proxy)), added


def production_nginx(data):
    return data.replace(b'/run/mnebyvpn-fi-route-canary.pid', b'/run/mnebyvpn-fi-route/nginx.pid').replace(
        b'error_log stderr crit;', b'error_log stderr warn;')


def active(unit):
    return subprocess.run(['systemctl', 'is-active', '--quiet', unit], capture_output=True, timeout=7).returncode == 0


def healthy():
    return all(active(unit) for unit in (DNS, SNI, GUARD, *SOCKETS))


def restore_public_dot():
    socket_unit = SOCKETS[0]
    if active(socket_unit):
        return
    require(all(active(unit) for unit in (DNS, SNI, GUARD)), 'fi_dot_dependencies_inactive')
    read(STATE / 'public-dot.enable', 128)
    require(command('systemctl', 'is-enabled', socket_unit).strip() == b'enabled',
            'fi_public_dot_not_enabled')
    command('systemctl', 'start', socket_unit, timeout=25)
    require(active(socket_unit), 'fi_public_dot_restart_failed')
    with socket.create_connection((FI, 853), timeout=5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=CONNECTION[2]):
            pass
    print('GOOGLE_555_FI_PUBLIC_DOT_RESTORED=true', flush=True)


def start():
    require(active(GUARD), 'fi_egress_guard_inactive')
    command('systemctl', 'stop', *SOCKETS, timeout=25)
    command('systemctl', 'restart', SNI, DNS, timeout=45)
    for _ in range(28):
        if active(DNS) and active(SNI):
            try:
                if wire_query('flow.google.com', 1, *CONNECTION) == (0, 1, [FI]):
                    break
            except (OSError, ValueError, EOFError):
                pass
        time.sleep(1)
    else:
        raise RuntimeError('fi_runtime_not_ready')
    command('systemctl', 'start', *SOCKETS, timeout=25)
    if not active(SOCKETS[0]):
        restore_public_dot()
    require(healthy(), 'fi_public_sockets_not_ready')


def snapshot(folder, values):
    private_dir(folder, create=True)
    for path, data in zip(FILES, values):
        immutable(folder / path.name, data)


def install(before, after):
    current = tuple(read(x, 500000) for x in FILES)
    require(all(value in (old, new) for value, old, new in zip(current, before, after)), 'fi_bundle_concurrent_change')
    for path, current_bytes, new_bytes in zip(FILES, current, after):
        if current_bytes != new_bytes:
            atomic_snapshot(path, new_bytes)


def rollback(work):
    if (work / 'committed').exists():
        return
    before = tuple(read(work / 'before' / x.name, 500000) for x in FILES)
    after = tuple(read(work / 'after' / x.name, 500000) for x in FILES)
    install(after, before)
    start()
    print('GOOGLE_555_FI_ROLLBACK_VERIFIED=true', flush=True)


def verify(names):
    def tls_check(name):
        try:
            with socket.create_connection((FI, 443), timeout=10) as raw:
                with ssl.create_default_context().wrap_socket(raw, server_hostname=name):
                    return 'verified'
        except (OSError, ValueError) as exc:
            return type(exc).__name__

    def one(name):
        results = dns_probe(name, CONNECTION, {FI})
        dns = results == {kind: 'routed' if kind == 'A' else 'empty' for kind in RR}
        return name, dns, tls_check(name)

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(one, names))
    for i, (name, dns, tls) in enumerate(results):
        if dns and tls != 'verified':
            results[i] = (name, dns, tls_check(name))
    for name, dns, tls in results:
        print('GOOGLE_555_FI', name, 'DNS', dns, 'TLS', tls, flush=True)
    return [name for name, dns, tls in results if not dns or tls != 'verified']


def apply(work, before, after, source):
    snapshot(work / 'before', before)
    snapshot(work / 'after', after)
    command('nginx', '-t', '-c', str(work / 'after' / 'RoutedNginxV2.conf'), timeout=15)
    unit = 'mnebydns-' + work.name
    # When the runner is interrupted, the timer restores both serving configs.
    runtime = os.environ['PYTHONPATH']
    command('systemd-run', '--quiet', '--unit=' + unit, '--on-active=6min',
            '--setenv=PYTHONPATH=' + runtime, sys.executable, '-B', __file__, 'rollback', str(work))
    try:
        install(before, after)
        start()
        failures = verify(source['hosts'])
        if failures:
            rollback(work)
        immutable(work / 'committed', (source['core_sha256'] + '\n').encode())
    except Exception:
        rollback(work)
        raise
    command('systemctl', 'stop', unit + '.timer')
    return failures


def refresh(work):
    restore_public_dot()
    require(healthy(), 'existing_fi_service_unhealthy')
    source = json.loads(read(work / 'source.json', 16000))
    before = tuple(read(x, 500000) for x in FILES)
    private_core = read(STATE / 'PrivateCorefile', 120000).decode('ascii')
    after, added = generate(before, private_core, source)
    if not added:
        require(not verify(source['hosts']), 'fi_public_google_verification_failed')
        print('GOOGLE_555_FI_LIVE=true added=0', flush=True)
        return
    failures = apply(work, before, after, source)
    if failures:
        require(not {'flow.google', 'flow-content.google'}.intersection(failures), 'fi_flow_route_unverified')
        require(all(name in added for name in failures), 'fi_existing_route_regression')
        reduced = dict(source, hosts=[name for name in source['hosts'] if name not in failures])
        after, added = generate(before, private_core, reduced)
        retry = work.with_name(work.name + '-verified')
        private_dir(retry, create=True)
        require(not apply(retry, before, after, reduced), 'fi_verified_subset_failed')
        for name in failures:
            print('GOOGLE_555_FI_UNVERIFIED=' + name, flush=True)
    print(f'GOOGLE_555_FI_LIVE=true added={len(added)} pending={len(failures)}', flush=True)


def main():
    host(FI)
    require(len(sys.argv) == 3 and re.fullmatch(r'/var/lib/mnebyvpn-nodekit/fi-test-01/dns-auth/google-refresh-[0-9]+-[0-9]+(?:-verified)?', sys.argv[2]), 'bad_work_path')
    work = Path(sys.argv[2])
    private_dir(work)
    with (STATE / '.google-route-refresh.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        {'refresh': refresh, 'rollback': rollback}[sys.argv[1]](work)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        label = str(exc) if re.fullmatch(r'[a-z0-9_]+', str(exc)) else type(exc).__name__
        print('GOOGLE_555_FI_BLOCKED=' + label, file=sys.stderr)
        raise SystemExit(2) from None

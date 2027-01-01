#!/usr/bin/env python3
"""Bounded external probe of existing operator-only VLESS credentials; no raw output."""
import argparse
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import subprocess
import time
import uuid

HOST = 'cdn.servgo.ru'
MODES = {'ws': (8443, '/mnebyvpn-vpn/ws'), 'xhttp': (443, '/mnebyvpn-vpn/xhttp')}
EXPECTED_IP = '89.125.90.101'


def config(mode, credential, port):
    target, path = MODES[mode]
    tls = {'serverName': HOST, 'allowInsecure': False}
    stream = {'network': mode, 'security': 'tls', 'tlsSettings': tls}
    if mode == 'ws':
        stream['wsSettings'] = {'path': path, 'headers': {'Host': HOST}}
    else:
        tls.update({'alpn': ['h2'], 'fingerprint': 'chrome'})
        stream['xhttpSettings'] = {'path': path, 'host': HOST, 'mode': 'stream-one'}
    return {'log': {'loglevel': 'none'}, 'inbounds': [
        {'listen': '127.0.0.1', 'port': port, 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': False}}],
        'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': HOST,
            'port': target, 'users': [{'id': credential, 'encryption': 'none'}]}]}, 'streamSettings': stream}]}


def tls_probe(mode):
    target, _ = MODES[mode]
    try:
        with socket.create_connection((HOST, target), timeout=6) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=HOST):
                return 'pass'
    except (OSError, ssl.SSLError) as exc:
        return type(exc).__name__


def check(mode, key, work):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    path = work / (mode + '.json')
    path.write_text(json.dumps(config(mode, key, port)))
    path.chmod(0o600)
    child = None
    try:
        xray = str(work / 'xray')
        test = subprocess.run([xray, 'run', '-test', '-config', str(path)], capture_output=True, timeout=8)
        if test.returncode:
            return 'client_config_error'
        child = subprocess.Popen([xray, 'run', '-config', str(path)], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(25):
            if child.poll() is not None:
                return 'client_exited'
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.2):
                    break
            except OSError:
                time.sleep(.12)
        else:
            return 'client_not_listening'
        def request(url):
            return subprocess.run(['curl', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}',
                '--connect-timeout', '6', '--max-time', '12', '--fail', '--silent', url],
                capture_output=True, timeout=15)
        result = request('https://example.com/')
        if result.returncode:
            return f'https_curl_{result.returncode}'
        result = request('https://api.ipify.org/')
        if result.returncode:
            return f'egress_curl_{result.returncode}'
        try:
            address = str(ipaddress.ip_address(result.stdout.decode().strip()))
        except (ValueError, UnicodeError):
            return 'egress_invalid'
        return 'pass' if address == EXPECTED_IP else 'unexpected_egress'
    except (OSError, subprocess.SubprocessError) as exc:
        return type(exc).__name__
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
        path.unlink(missing_ok=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--work', type=Path)
    p.add_argument('--self-test', action='store_true')
    args = p.parse_args()
    if args.self_test:
        for mode, (port, path) in MODES.items():
            out = config(mode, str(uuid.UUID(int=1)), 18200)['outbounds'][0]
            assert out['settings']['vnext'][0]['port'] == port
            assert out['settings']['vnext'][0]['address'] == HOST
            assert out['streamSettings'][mode+'Settings']['path'] == path
            assert out['streamSettings']['tlsSettings']['allowInsecure'] is False
        print('DE89_OPERATOR_OFFLINE=PASS')
        return 0
    assert args.work is not None
    try:
        key = str(uuid.UUID((args.work/'key').read_text().strip()))
        (args.work/'key').unlink()
        good = True
        for mode in MODES:
            print(f'DE89_EXTERNAL_{mode.upper()}_TLS={tls_probe(mode)}', flush=True)
            result = check(mode, key, args.work)
            print(f'DE89_EXTERNAL_{mode.upper()}_OPERATOR_HTTPS_AND_EGRESS={result}', flush=True)
            good = good and result == 'pass'
        return 0 if good else 2
    except (OSError, ValueError, UnicodeError):
        print('DE89_OPERATOR_PROBE=invalid_input', flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

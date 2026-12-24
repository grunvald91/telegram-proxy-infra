#!/usr/bin/env python3
"""Read-only DE89 audit. Never print raw client IDs or secrets."""
import argparse
import datetime as dt
import json
import pathlib
import socket
import subprocess
import tempfile
import time
import uuid

CONF = pathlib.Path('/etc/mnebyvpn/xray-canary.json')
STATE = pathlib.Path('/var/lib/mnebyvpn-vpn/state.json')
XRAY = '/opt/xray/xray'
HOST = 'cdn.servgo.ru'
TRANSPORTS = {
    'ws': (8443, 18943, '/mnebyvpn-vpn/ws'),
    'xhttp': (443, 18945, '/mnebyvpn-vpn/xhttp'),
}
MAX_CLIENTS = 12


def expected_ids(state, now):
    if not isinstance(state, dict):
        raise ValueError('bad state')
    return {str(uuid.UUID(item['credential'])) for item in state.values()
            if item.get('enabled') is True and
            dt.datetime.fromisoformat(item['expiresAt'].replace('Z', '+00:00')) > now}


def transport_ids(config, mode):
    _, listen_port, path = TRANSPORTS[mode]
    found = [i for i in config['inbounds'] if i.get('port') == listen_port]
    if len(found) != 1:
        return None
    inbound = found[0]
    stream = inbound.get('streamSettings', {})
    if (inbound.get('listen') != '127.0.0.1' or inbound.get('protocol') != 'vless' or
            stream.get('network') != mode or stream.get('security', 'none') != 'none' or
            stream.get(mode + 'Settings', {}).get('path') != path):
        return None
    return {str(uuid.UUID(c['id'])) for c in inbound['settings']['clients']}


def client_config(mode, credential, port):
    public_port, _, path = TRANSPORTS[mode]
    tls = {'serverName': HOST, 'allowInsecure': False}
    stream = {'network': mode, 'security': 'tls', 'tlsSettings': tls}
    if mode == 'ws':
        stream['wsSettings'] = {'path': path, 'headers': {'Host': HOST}}
    else:
        tls['alpn'] = ['h2']
        stream['xhttpSettings'] = {'path': path, 'host': HOST, 'mode': 'stream-one'}
    return {'log': {'loglevel': 'none'}, 'inbounds': [
        {'listen': '127.0.0.1', 'port': port, 'protocol': 'socks',
         'settings': {'auth': 'noauth', 'udp': False}}], 'outbounds': [
        {'protocol': 'vless', 'settings': {'vnext': [{'address': HOST,
              'port': public_port, 'users': [{'id': credential, 'encryption': 'none'}]}]},
         'streamSettings': stream}]}


def probe(mode, credential):
    # This never touches the production interface, state, or listener.
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='de89-vpn-audit-', dir='/run') as work:
        path = pathlib.Path(work) / 'client.json'
        path.write_text(json.dumps(client_config(mode, credential, port)))
        path.chmod(0o600)
        if subprocess.run([XRAY, 'run', '-test', '-config', str(path)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=8).returncode:
            return 'client_config_error'
        child = subprocess.Popen([XRAY, 'run', '-config', str(path)],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        try:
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
            result = subprocess.run(['curl', '--noproxy', '', '--proxy',
                f'socks5h://127.0.0.1:{port}', '--connect-timeout', '5', '--max-time', '10',
                '--fail', '--silent', '--output', '/dev/null', 'https://example.com/'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
            return 'pass' if result.returncode == 0 else f'curl_{result.returncode}'
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', action='store_true')
    args = parser.parse_args()
    try:
        state = json.loads(STATE.read_text())
        config = json.loads(CONF.read_text())
        expected = expected_ids(state, dt.datetime.now(dt.timezone.utc))
        print(f'DE89_ACTIVE_STATE_COUNT={len(expected)}', flush=True)
        all_ok = bool(expected)
        for mode in TRANSPORTS:
            ids = transport_ids(config, mode)
            prefix = f'DE89_{mode.upper()}'
            if ids is None:
                print(prefix + '_CONFIG=missing_or_unexpected', flush=True)
                all_ok = False
                continue
            parity = ids == expected
            print(f'{prefix}_CLIENT_COUNT={len(ids)}', flush=True)
            print(f'{prefix}_STATE_PARITY={str(parity).lower()}', flush=True)
            all_ok = all_ok and parity
            if not args.probe:
                continue
            if not expected or len(expected) > MAX_CLIENTS:
                print(prefix + '_PROBE=not_run_empty_or_over_limit', flush=True)
                all_ok = False
                continue
            counts = {}
            for credential in sorted(expected):
                try:
                    result = probe(mode, credential)
                except (OSError, subprocess.SubprocessError):
                    result = 'local_probe_error'
                counts[result] = counts.get(result, 0) + 1
            print(prefix + '_NODE_PUBLIC_PATH_RESULTS=' + json.dumps(counts, sort_keys=True), flush=True)
            all_ok = all_ok and counts == {'pass': len(expected)}
        return 0 if all_ok else 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print('DE89_AUDIT=invalid_local_state_or_config', flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

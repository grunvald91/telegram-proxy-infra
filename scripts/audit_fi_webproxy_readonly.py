#!/usr/bin/env python3
"""Read-only RU/FI WEB proxy inventory. Only aggregate results leave runner logs.
Candidate nginx upstreams are NOT proof of Telegram WEB connectivity.
"""
import ipaddress
import json
import pathlib
import re
import subprocess
import sys

def command(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return p.stdout if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None

def ipv4(value):
    try:
        ip = ipaddress.IPv4Address(value)
        return str(ip) if not ip.is_loopback and not ip.is_unspecified else None
    except ValueError:
        return None

def upstreams(config):
    # Literal proxy_pass and upstream server candidates only. No variables,
    # hostnames, HTTP paths, secrets or entire configuration in the report.
    out = set()
    for line in config.splitlines():
        m = re.match(r'^\s*(?:proxy_pass|server)\s+(?:https?://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?=[\s/;])', line)
        if m and ipv4(m[1]) and 0 < int(m[2]) <= 65535:
            out.add((ipv4(m[1]), int(m[2])))
    return sorted(out)

def listeners(raw):
    out = set()
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        host, sep, port = fields[3].rpartition(':')
        if sep and port.isdigit() and (host in ('*', '0.0.0.0', '[::]') or ipv4(host)):
            out.add((host, int(port)))
    return sorted(out)

def addresses(raw):
    return sorted({ip for iface in json.loads(raw) for a in iface.get('addr_info', [])
                   if a.get('family') == 'inet' and (ip := ipv4(a.get('local', '')))})

def inventory():
    cfg = command(['nginx', '-T'])
    addr = command(['ip', '-j', '-4', 'addr', 'show'])
    sock = command(['ss', '-H', '-lnt'])
    units = command(['systemctl', 'list-units', '--type=service', '--state=running', '--no-legend', '--plain'])
    # Count only names of active relevant service types. Never print service
    # details, command lines, credentials, profiles or nginx output.
    active = {}
    for name, pattern in [('web', r'tproxy-server'), ('mtproxy', r'(?:mtproxy|telemt|mtg)'), ('nginx', r'nginx')]:
        active[name] = None if units is None else sum(
            bool(re.search(pattern, line.split()[0], re.I)) for line in units.splitlines() if line.split())
    return {'addresses': None if addr is None else addresses(addr),
            'upstreams': None if cfg is None else upstreams(cfg),
            'listeners': None if sock is None else listeners(sock),
            'active': active}

def compare(ru, fi):
    known = all(v is not None for v in [ru['upstreams'], ru['addresses'], fi['addresses'], fi['listeners']])
    candidates = [] if not known else [(host,port) for host,port in ru['upstreams'] if host in fi['addresses'] and host not in ru['addresses']]
    matched = [(host,port) for host,port in candidates if any(
        p == port and h in (host, '0.0.0.0') for h,p in fi['listeners'])]
    return {'ru_running_web_units': ru['active']['web'],
            'fi_running_web_units': fi['active']['web'],
            'fi_running_mtproxy_units': fi['active']['mtproxy'],
            'ru_nginx_inventory_available': ru['upstreams'] is not None,
            'fi_address_and_listener_inventory_available': fi['addresses'] is not None and fi['listeners'] is not None,
            'ru_literal_upstreams_matching_fi_addresses': len(candidates) if known else None,
            'matching_fi_tcp_listeners': len(matched) if known else None,
            'telegram_application_e2e_verified': False}

def self_test():
    assert upstreams(' proxy_pass http://10.2.0.3:8082/private;\n server 127.0.0.1:2399;\n proxy_pass http://$backend;') == [('10.2.0.3', 8082)]
    assert listeners('LISTEN 0 128 10.2.0.3:8082 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:8083 0.0.0.0:*') == [('10.2.0.3',8082)]
    ru = {'addresses':['10.2.0.2'], 'upstreams': [('10.2.0.3',8082),('10.2.0.4',8082)], 'active': {'web': 0}}
    fi = {'addresses':['10.2.0.3'], 'listeners':[('0.0.0.0',8082)], 'active':{'web':1,'mtproxy':1}}
    result = compare(ru,fi)
    assert result['ru_literal_upstreams_matching_fi_addresses'] == result['matching_fi_tcp_listeners'] == 1
    assert result['telegram_application_e2e_verified'] is False
    fi['addresses'] = None
    assert compare(ru,fi)['matching_fi_tcp_listeners'] is None

if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--self-test']:
            self_test()
        elif len(sys.argv) == 4 and sys.argv[1] == '--compare':
            print(json.dumps(compare(*(json.loads(pathlib.Path(p).read_text()) for p in sys.argv[2:])), sort_keys=True))
        elif sys.argv[1:] == ['--inventory']:
            print(json.dumps(inventory()))
        else:
            raise ValueError('mode')
    except Exception:
        # No exception containing live output is logged.
        print('WEB_PROXY_INVENTORY_ERROR', file=sys.stderr)
        sys.exit(2)

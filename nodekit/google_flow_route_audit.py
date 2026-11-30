#!/usr/bin/env python3
"""Read-only coverage and wire checks for public Google Flow endpoints."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import http.client
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import sys
from urllib.parse import urlsplit
from urllib.request import urlopen

from fi_dns_metered_dot import valid_answer
from fi_dns_origin_canary import read_exact
from fi_shared_routes import DE, FI, HOST, decode_pattern

RU = '188.120.254.223'
RR = {'A': 1, 'AAAA': 28, 'CNAME': 5, 'HTTPS': 65, 'SVCB': 64}
FLOW = {
    'flow.google': 'browser document',
    'flow.google.com': 'browser document',
    'labs.google': 'browser document',
    'accounts.google.com': 'official sign-in link',
    'support.google.com': 'official help',
    'fonts.googleapis.com': 'browser stylesheet',
    'fonts.gstatic.com': 'browser font',
    'www.gstatic.com': 'browser assets',
    'aisandbox-pa.googleapis.com': 'public HTML hint',
    'aisandbox-pa-webchannel.clients6.google.com': 'public HTML hint',
    'lh3.googleusercontent.com': 'public HTML hint',
    'flow-content.google': 'authenticated use unverified',
}
ENTRY_PATHS = {
    'flow.google': '/', 'flow.google.com': '/', 'flow-content.google': '/', 'labs.google': '/fx/tools/flow',
    'support.google.com': '/flow/answer/16353333',
}
SOURCES = {
    'products': 'https://about.google/products/',
    'workspace': 'https://knowledge.workspace.google.com/admin/security/firewall-and-proxy-settings',
    'gemini': 'https://knowledge.workspace.google.com/admin/generative-ai/gemini-app/gemini-app-firewall-settings',
    'chrome': 'https://support.google.com/chrome/a/answer/6334001',
    'android': 'https://support.google.com/work/android/answer/10513641',
}
GOOGLE = re.compile(
    r'(?<![\w.*-])(?:\*\.)?(?:[a-z0-9-]+\.)*'
    r'(?:google(?:\.(?:com|net|[a-z]{2})(?:\.[a-z]{2})?)?|'
    r'(?:googleapis|googleusercontent|gstatic|googlevideo|youtube|ytimg|ggpht|'
    r'withgoogle|appspot|doubleclick|googletagmanager|google-analytics|gvt[12]|1e100)\.(?:com|net)|pki\.goog)'
    r'(?![\w.-])', re.I,
)
TEMPLATE = re.compile(r'(?ms)^[ \t]*template[ \t]+IN[ \t]+A[ \t]+(\S+)[ \t]+\{(.*?)^\s*\}')
MAP = re.compile(r'(?ms)^\s*map\s+\$ssl_preread_server_name\s+(\$\w+)\s*\{(.*?)^\s*\}')
UNKNOWN = 'unverified'
SNAPSHOTS = {
    'DE shared CoreDNS': ('de-core', 'core'),
    'RU ingress SNI': ('ru-sni', 'sni'),
    'DE egress SNI': ('de-sni', 'sni'),
    'DE personal policy on RU': ('ru-personal', 'json'),
    'DE personal policy on DE': ('de-personal', 'json'),
    'FI active CoreDNS': ('fi-core', 'core'),
    'FI active SNI': ('fi-sni', 'sni'),
}


def classify(name, exact, families, uncertain=False, subdomains_only=()):
    if name in exact:
        return 'exact'
    if any(name == root or name.endswith('.' + root) for root in families):
        return 'suffix'
    if any(name.endswith('.' + root) for root in subdomains_only):
        return 'suffix'
    return UNKNOWN if uncertain else 'missing'


def core_coverage(text, names):
    blocks = list(TEMPLATE.finditer(text))
    headers = re.findall(r'(?m)^\s*template\s+IN\s+A\s+\S+\s*\{', text)
    uncertain = not blocks or len(blocks) != len(headers) or bool(re.search(r'(?m)^\s*import\b', text))
    exact, families = set(), set()
    for block in blocks:
        zone, body = block.groups()
        matches = re.findall(r'(?m)^\s*match\s+(.+)$', body)
        answers = re.findall(r'(?m)^\s*answer\s+"{{ \.Name }} \d+ IN A ([\d.]+)"\s*$', body)
        if len(answers) != 1 or answers[0] not in {RU, DE, FI} or not matches:
            uncertain = True
            continue
        try:
            for pattern in matches:
                items, roots = decode_pattern(pattern)
                if zone != '.' and (roots or items != {zone.rstrip('.').lower()}):
                    raise ValueError('noncanonical zone')
                exact.update(items)
                families.update(roots)
        except ValueError:
            uncertain = True
    return {name: classify(name, exact, families, uncertain) for name in names}


def personal_coverage(text, names):
    rules = json.loads(text)
    if not isinstance(rules, list) or not rules or any(
        not isinstance(rule, str) or not HOST.fullmatch(rule.removeprefix('*.')) for rule in rules
    ):
        raise ValueError('invalid personal policy')
    exact = {rule for rule in rules if not rule.startswith('*.')}
    suffix = {rule[2:] for rule in rules if rule.startswith('*.')}
    return {name: classify(name, exact, (), subdomains_only=suffix) for name in names}


def sni_coverage(text, names, maps):
    exact, families, subdomains = set(), set(), set()
    blocks = [body for variable, body in MAP.findall(text) if variable in maps]
    uncertain = not blocks
    for block in blocks:
        rows = [line.split('#', 1)[0].strip() for line in block.splitlines()]
        hostnames = 'hostnames;' in rows
        for row in rows:
            if not row or row == 'hostnames;':
                continue
            parts = row.split(None, 1)
            if len(parts) != 2:
                uncertain = True
                continue
            key, value = parts
            if key == 'default':
                uncertain |= value != '"";'
            elif value in ('"";', "'';"):
                uncertain = True
            elif key.startswith('.') and hostnames and HOST.fullmatch(key[1:]):
                families.add(key[1:])
            elif key.startswith('*.') and hostnames and HOST.fullmatch(key[2:]):
                subdomains.add(key[2:])
            elif HOST.fullmatch(key) and value.endswith(';'):
                exact.add(key)
            else:
                uncertain = True
    return {name: classify(name, exact, families, uncertain, subdomains) for name in names}


class GoogleSources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hosts = set()
        self.hidden = False

    def handle_starttag(self, tag, attrs):
        if tag in {'script', 'style'}:
            self.hidden = True
        if tag == 'a':
            self.add(dict(attrs).get('href') or '')

    def handle_endtag(self, tag):
        if tag in {'script', 'style'}:
            self.hidden = False

    def handle_data(self, data):
        if not self.hidden:
            self.add(data)

    def add(self, value):
        for match in GOOGLE.finditer(value):
            name = match[0].lower()
            if HOST.fullmatch(name.removeprefix('*.')):
                self.hosts.add(name)


def fetch_inventory(source):
    try:
        with urlopen(source, timeout=12) as response:
            html = response.read(4_000_001)
        if len(html) > 4_000_000:
            return None
        parser = GoogleSources()
        parser.feed(html.decode('utf-8'))
        return sorted(parser.hosts) or None
    except (OSError, ValueError, http.client.HTTPException):
        return None


def wire_query(host, kind, address, port, sni):
    question = struct.pack('!6H', secrets.randbits(16), 256, 1, 0, 0, 0)
    question += b''.join(bytes([len(label)]) + label.encode('ascii') for label in host.split('.'))
    question += b'\0' + struct.pack('!2H', kind, 1)
    with socket.create_connection((address, port), timeout=5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=sni) as tls:
            tls.sendall(struct.pack('!H', len(question)) + question)
            size = struct.unpack('!H', read_exact(tls, 2))[0]
            if size > 16384:
                raise ValueError('oversized response')
            reply = read_exact(tls, size)
    valid_answer(question, reply)
    flags, _, count = struct.unpack_from('!3H', reply, 2)
    ips = []
    offset = len(question)
    for _ in range(count):
        while reply[offset] and not reply[offset] & 0xc0:
            offset += 1 + reply[offset]
        offset += 2 if reply[offset] else 1
        typ, cls, _, length = struct.unpack_from('!HHIH', reply, offset)
        offset += 10
        if typ == 1 and cls == 1 and length == 4:
            ips.append(str(ipaddress.IPv4Address(reply[offset:offset + length])))
        offset += length
    return flags & 15, count, ips


def dns_probe(host, connection, edges):
    result = {}
    for label, kind in RR.items():
        try:
            status, count, ips = wire_query(host, kind, *connection)
            if status:
                result[label] = f'rcode_{status}'
            elif label == 'A':
                result[label] = ('routed' if count == 1 and set(ips).issubset(edges) and ips
                                 else 'other_answer' if count else 'empty')
            else:
                result[label] = 'other_answer' if count else 'empty'
        except (OSError, ValueError, EOFError, IndexError, struct.error):
            result[label] = UNKNOWN
    return result


def https_probe(host, address):
    path = ENTRY_PATHS.get(host, '/')
    try:
        with socket.create_connection((address, 443), timeout=6) as raw:
            context = ssl.create_default_context()
            context.set_alpn_protocols(['http/1.1'])
            with context.wrap_socket(raw, server_hostname=host) as tls:
                tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode('ascii'))
                response = http.client.HTTPResponse(tls)
                response.begin()
                location = urlsplit(response.getheader('Location', ''))
                target = location.hostname
                return {'tls': 'verified', 'status': response.status,
                        'redirect_host': target if target in FLOW else ('other' if target else None),
                        'relative_redirect': bool(location.path and not target)}
    except ssl.SSLCertVerificationError:
        return {'tls': 'certificate_error'}
    except (OSError, ValueError, EOFError, http.client.HTTPException):
        return {'tls': UNKNOWN}


def coverage(path, names):
    result = {}
    for title, (filename, kind) in SNAPSHOTS.items():
        try:
            raw = (path / filename).read_bytes()
            if len(raw) > (2_000_000 if filename.startswith(('ru-', 'de-')) else 500_000):
                raise ValueError('truncated snapshot')
            text = raw.decode()
            if kind == 'core':
                result[title] = core_coverage(text, names)
            elif kind == 'json':
                result[title] = personal_coverage(text, names)
            else:
                maps = {'$fi_upstream'} if filename == 'fi-sni' else {'$direct_mtproxy_backend'}
                result[title] = sni_coverage(text, names, maps)
        except (OSError, ValueError):
            result[title] = dict.fromkeys(names, UNKNOWN)
    return result


def fi_origin():
    connection = ('127.0.0.1', 8853, 'aaaaaaaaaaaa.fi.mnebyvpn.site')
    with ThreadPoolExecutor(max_workers=4) as pool:
        result = dict(zip(ENTRY_PATHS, pool.map(
            lambda name: dns_probe(name, connection, {FI}), ENTRY_PATHS)))
    print(json.dumps(result, sort_keys=True))


def load_fi_origin(path):
    try:
        data = json.loads((path / 'fi-origin').read_text())
        allowed = {'routed', 'empty', 'other_answer', UNKNOWN} | {f'rcode_{i}' for i in range(1, 16)}
        if set(data) == set(ENTRY_PATHS) and all(
            set(result) == set(RR) and all(value in allowed for value in result.values())
            for result in data.values()
        ):
            return data
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return {}


def main():
    if sys.argv[1:] == ['--fi-origin']:
        fi_origin()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshots', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--live', action='store_true')
    args = parser.parse_args()
    wire = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        inventory = dict(zip(SOURCES, pool.map(fetch_inventory, SOURCES.values())))
        if args.live:
            for country, dns, edges, https in (
                ('DE shared via RU', (RU, 853, 'dns.mnebyvpn.site'), {RU}, RU),
                ('FI unmetered origin and public HTTPS', None, {FI}, FI),
            ):
                origin = {} if dns else load_fi_origin(args.snapshots)

                def probe(host):
                    return {'dns': dns_probe(host, dns, edges) if dns else origin.get(host),
                            'https': https_probe(host, https)}
                wire[country] = dict(zip(ENTRY_PATHS, pool.map(probe, ENTRY_PATHS)))
    names = set(FLOW)
    for candidates in inventory.values():
        names.update(name for name in candidates or () if not name.startswith('*.'))
    obj = {'sources': SOURCES, 'source_inventory': inventory, 'flow_evidence': FLOW,
           'coverage': coverage(args.snapshots, sorted(names)), 'public_wire': wire}
    args.report.write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n')
    print('| Flow host | ' + ' | '.join(SNAPSHOTS) + ' |')
    print('|---|' + '---|' * len(SNAPSHOTS))
    for name in FLOW:
        print('| ' + name + ' | ' + ' | '.join(values[name] for values in obj['coverage'].values()) + ' |')
    for key, entries in inventory.items():
        print(f'{key}: {len(entries)} candidate patterns' if entries else f'{key}: source unverified')
    for key, results in wire.items():
        for name, result in results.items():
            print(key, name, json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

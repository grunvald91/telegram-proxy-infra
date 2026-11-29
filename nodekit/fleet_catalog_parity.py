#!/usr/bin/env python3
"""Read-only parity report for the shared DE catalog, independent of product."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from fi_shared_routes import parse
from google_flow_route_audit import coverage, UNKNOWN, SNAPSHOTS

CAPCUT = ('capcut.com', 'www.capcut.com')
COVERED = {'exact', 'suffix'}


def summarize(snapshots):
    raw = (snapshots / 'de-core').read_bytes()
    catalog = parse(raw.decode())
    exact, families = catalog['exact'], catalog['families']
    # A family needs an apex AND suffix coverage, not merely one exact host.
    # The synthetic label is checked against config only, never queried on DNS.
    child = {root: 'mnebydns-parity-probe.' + root for root in families}
    names = sorted(set(exact) | set(families) | set(child.values()) | set(CAPCUT))
    matrix = coverage(snapshots, names)
    stable = False
    try:
        stable = (snapshots / 'de-stable').read_text().strip() == sha256(raw).hexdigest()
    except OSError:
        pass
    targets = {}
    for name, values in matrix.items():
        counts = Counter(values[x] for x in exact)
        family_counts = Counter()
        for root, probe in child.items():
            if values[root] in COVERED and values[probe] == 'suffix':
                result = 'covered'
            elif UNKNOWN in (values[root], values[probe]):
                result = UNKNOWN
            else:
                result = 'missing'
            family_counts[result] += 1
        targets[name] = {
            'exact': dict(counts), 'families': dict(family_counts),
            'capcut': {host: values[host] for host in CAPCUT},
        }
    # Do not publish user-added domains or raw server configurations.
    return {
        'source_sha256': sha256(raw).hexdigest(),
        'source_stable_checkpoint_verified': stable,
        'source_exact_count': len(exact), 'source_family_count': len(families),
        'targets': targets, 'wire_verified': False,
        'capcut_scope': 'apex and www only; application dependencies not established',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshots', type=Path)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    try:
        report = summarize(args.snapshots)
    except (OSError, ValueError, UnicodeError):
        # An unparseable or absent source must never be reported as empty parity.
        report = {'source_status': UNKNOWN, 'wire_verified': False}
        args.report.write_text(json.dumps(report) + '\n')
        raise SystemExit('Shared source unavailable or unsupported; parity unverified')
    args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print('Source stable checkpoint:', report['source_stable_checkpoint_verified'])
    print('Source SHA256:', report['source_sha256'])
    print('Source exact:', report['source_exact_count'], 'families:', report['source_family_count'])
    for name, target in report['targets'].items():
        print(name, json.dumps(target, sort_keys=True))
    if not report['source_stable_checkpoint_verified']:
        raise SystemExit('Source checkpoint unverified; do not use snapshot for deployment')


if __name__ == '__main__':
    main()

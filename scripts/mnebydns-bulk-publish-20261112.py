#!/usr/bin/env python3
"""CAS publisher for an additive owner-domain batch under the route lock."""

from pathlib import Path
import sys

# Use the installed helper, including its metadata and resolver safeguards.
sys.path.insert(0, '/opt/mnebydns-maintenance')
import mnebydns_safe_deploy as deploy


def publish(phase, base):
    if phase not in {'stage', 'rollback'}:
        raise ValueError('Invalid bulk transition')
    deploy.verify_system()
    deploy.validate_owner_checkpoint(base)
    if (base / 'mode').read_text().strip() != 'bulk':
        raise ValueError('Invalid bulk stage mode')
    paths = (base / 'dns.before', base / 'dns.pilot')
    for path in paths:
        deploy.validate_owner_candidate(path)
    before, pilot = (path.read_bytes() for path in paths)
    deploy.preserved(before, pilot, scope='additive')
    deploy.ensure_hot_reload_config(before)
    deploy.ensure_hot_reload_config(pilot)
    deploy.ensure_dns_reader_access()
    source, dest = (before, pilot) if phase == 'stage' else (pilot, before)
    live = deploy.LIVE['dns']
    state, current = deploy.regular_read(live)
    if current == dest:
        return
    if current != source:
        raise RuntimeError('Bulk source differs from live CoreDNS')
    actual = deploy.atomic_replace(live, state, dest)
    deploy.ensure_dns_reader_access()
    if actual.sha256 != deploy.digest(dest):
        raise RuntimeError('Bulk DNS publication checksum mismatch')


if __name__ == '__main__':
    publish(sys.argv[1], Path(sys.argv[2]))

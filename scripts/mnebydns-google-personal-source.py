#!/usr/bin/env python3
"""Read confirmed Google exact routes from the single live DE source."""
import importlib.util
import json
import re
import sys
from pathlib import Path

path = Path(__file__).with_name('mnebydns-owner-google-approved.py')
spec = importlib.util.spec_from_file_location('approved', path)
assert spec and spec.loader
approved = importlib.util.module_from_spec(spec)
spec.loader.exec_module(approved)
owner = approved.owner


def main():
    if not owner.live_checkpoint_unchanged():
        raise RuntimeError('Shared route checkpoint differs from live configuration')
    candidates = sorted(set(approved.inventory()) | {'flow.google'})
    core = approved.bulk.plan.read_exact_remote('de', '/opt/mnebydns-dot/Corefile')
    nginx = approved.bulk.plan.read_exact_remote('de', '/etc/nginx/nginx.conf')
    selected = approved.committed_routes(candidates, dict.fromkeys(candidates, ('PENDING', '1')), core, nginx)
    hosts = [host for host, _ in selected]
    if not {'flow.google', 'flow-content.google'}.issubset(hosts) or not owner.live_checkpoint_unchanged():
        raise RuntimeError('Flow entry or media route is missing from the verified shared checkpoint')
    print(json.dumps({'hosts': hosts, 'core_sha256': approved.bulk.sha(core)}))


def shared_snapshot(expected):
    """Reuse the confirmed source compiler; never read a consumer as authority."""
    if not re.fullmatch(r'[a-f0-9]{64}', expected):
        raise ValueError('invalid_shared_policy_digest')
    spec = importlib.util.spec_from_file_location('shared_controller', path.with_name('mnebydns-shared-policy-controller.py'))
    assert spec and spec.loader
    controller = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(controller)
    snap = controller.snapshot()
    if snap['policy_sha256'] != expected:
        raise RuntimeError('shared_policy_changed_since_reconciliation')
    print(json.dumps(snap, sort_keys=True))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--shared-snapshot':
        shared_snapshot(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit(2)

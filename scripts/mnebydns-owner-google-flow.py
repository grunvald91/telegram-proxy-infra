#!/usr/bin/env python3
"""Add the exact Google Flow entry host through the guarded owner queue."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'nodekit'))
from google_flow_route_audit import RU, https_probe

ENTRY = 'flow.google'
TARGET = 'flow.google.com'
HELPER = ROOT / 'scripts/mnebydns-antigravity-owner-live-activate-20261110.py'
spec = importlib.util.spec_from_file_location('owner_activation', HELPER)
if spec is None or spec.loader is None:
    raise RuntimeError('Owner activation helpers are unavailable')
activation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(activation)
owner = activation.owner


def verify_redirect():
    result = https_probe(ENTRY, RU)
    if (result.get('tls') != 'verified' or result.get('status') not in {301, 302, 307, 308}
            or result.get('redirect_host') != TARGET):
        raise RuntimeError('FLOW_PUBLIC_TLS_REDIRECT_UNVERIFIED')
    print(f'FLOW_PUBLIC_TLS_REDIRECT={result["status"]}:{TARGET}', flush=True)


def cancel(canary):
    row = owner.sql(
        "UPDATE dns_admin_domains SET status='ROLLBACK_REQUESTED',revision=revision+1,updated_at=now()"
        f" WHERE domain='{ENTRY}' AND id={canary['id']} AND revision={canary['revision']}"
        " AND status='CANARY' RETURNING id"
    ).strip()
    if row != canary['id']:
        raise RuntimeError('FLOW_ROLLBACK_REQUEST_NOT_PERSISTED')
    owner.cancel_canary(activation.make_item(ENTRY, activation.record(ENTRY)))
    if not owner.live_checkpoint_unchanged():
        raise RuntimeError('FLOW_ROLLBACK_CHECKPOINT_UNVERIFIED')


def activate():
    print('FLOW_SHARED_EXACT_ROUTE_PREFLIGHT=DE89_PROVISIONER_AND_PYTHON_DEPLOYER', flush=True)
    if not owner.live_checkpoint_unchanged():
        raise RuntimeError('FLOW_SHARED_CHECKPOINT_DRIFT')
    owner.sql(
        "INSERT INTO dns_admin_domains (domain,product,status)"
        f" VALUES ('{ENTRY}','Google Flow','PENDING') ON CONFLICT (domain) DO NOTHING"
    )
    state = activation.record(ENTRY)
    if state['status'] in {'ACTIVE', 'COVERED'}:
        owner.oracle_canary_check(ENTRY, True)
        verify_redirect()
        return
    if state['status'] not in {'PENDING', 'FAILED'}:
        raise RuntimeError('FLOW_OWNER_TRANSITION_IN_PROGRESS')
    if owner.sql(
        "SELECT count(*) FROM dns_admin_domains WHERE status IN ("
        "'APPLY_REQUESTED','PROBING','CANARY','CONFIRM_REQUESTED','CONFIRMING',"
        "'ROLLBACK_REQUESTED','REMOVAL_PENDING','REMOVING')"
    ).strip() != '0':
        raise RuntimeError('FLOW_OTHER_OWNER_TRANSITION_IN_PROGRESS')

    owner.oracle_canary_check(ENTRY, False)
    pending = activation.request_apply(ENTRY, state)
    owner.apply(activation.make_item(ENTRY, pending))
    canary = activation.record(ENTRY)
    if canary['status'] != 'CANARY' or canary['run'] != owner.RUNID:
        raise RuntimeError('FLOW_CANARY_NOT_VERIFIED')
    try:
        verify_redirect()
    except RuntimeError:
        cancel(canary)
        raise
    confirmed = activation.request_confirm(ENTRY, canary)
    owner.confirm(activation.make_item(ENTRY, confirmed))
    final = activation.record(ENTRY)
    if final['status'] != 'ACTIVE' or final['run'] != owner.RUNID or not owner.live_checkpoint_unchanged():
        raise RuntimeError('FLOW_PERMANENT_CHECKPOINT_NOT_VERIFIED')
    owner.oracle_canary_check(ENTRY, True)
    verify_redirect()
    print('FLOW_SHARED_EXACT_ROUTE_ACTIVE=true', flush=True)


if __name__ == '__main__':
    if sys.argv[1:] == ['self-test']:
        assert owner._render.validate_domain(ENTRY) == 'flow.google'
        assert owner._render.validate_domain(TARGET) == 'flow.google.com'
        print('FLOW_SHARED_EXACT_ROUTE_OFFLINE=PASS')
    elif sys.argv[1:] == ['run'] and owner.RUNID.isdigit():
        activate()
    else:
        raise SystemExit('usage: mnebydns-owner-google-flow.py self-test|run')

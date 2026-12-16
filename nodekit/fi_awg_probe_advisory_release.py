#!/usr/bin/env python3
"""Promote just FI217 enrollment/confirmation policy. No VPN/site/key changes."""
from __future__ import annotations

import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import fi_awg_unified_subscription_activate as pinned

FIX = '22b70a02dd38e1a7cb98ee0dd5b8e22a4354de11'
WORKER_FILES = (
    'packages/provisioning/src/awg-controller-grants.ts',
    'packages/provisioning/src/awg-controller-outbox.ts',
    'packages/provisioning/src/awg-device-registration-worker.ts',
)
SQL_FILE = 'db/migrations/0161_fi_awg_probe_advisory.sql'
DB = ['docker','exec','-i','mnebyvpn-stage-postgres','psql','-X','-q','-A','-t',
      '-v','ON_ERROR_STOP=1','-U','mnebyvpn_stage','-d','mnebyvpn_stage']
SOURCE_BLOBS = {'packages/provisioning/src/awg-controller-grants.ts': 'b5b6fbdbd4f7c4a8162384cebadcf87734370f87', 'packages/provisioning/src/awg-controller-outbox.ts': '5332712d9981802e4fa5a21d2dd70278763c97f5', 'packages/provisioning/src/awg-device-registration-worker.ts': '0be2822b92b6e6b255a7c6f636615128ec121e63', 'db/migrations/0161_fi_awg_probe_advisory.sql': '0eb4bc62d0a51639ef7555d867bac77a462547f7'}


def sha(data: bytes) -> str:
    return pinned.git_blob(data)


def verified(path: Path, expected: str) -> bytes:
    raw = pinned.trusted(path, 100000)
    if sha(raw) != expected:
        raise pinned.Blocked('unapproved blob')
    return raw


def ensure_running(path: Path) -> None:
    for _ in range(10):
        if (pinned.active() and pinned.show('SubState') == 'running'
            and pinned.show('WorkingDirectory') == str(path)):
            time.sleep(2)
            if pinned.active() and pinned.show('SubState') == 'running':
                return
        time.sleep(1)
    raise pinned.Blocked('signed delivery worker did not stay running')


def load_worker(dropin: bytes, release: Path) -> None:
    pinned.put_systemd_dropin(dropin)
    pinned.cmd(['systemctl','daemon-reload'])
    pinned.cmd(['systemctl','restart',pinned.UNIT],timeout=45)
    ensure_running(release)


def current_policy() -> str:
    q = """SELECT count(*)::text FROM pg_proc p
      JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE n.nspname='public' AND p.proname IN
      ('awg_controller_enqueue_fi_subscription','website_request_fi_awg_device')
      AND p.prosecdef AND p.prosrc NOT LIKE '%interval ''1 hour''%'
      AND p.prosrc LIKE '%verified_at<=clock_timestamp()+interval ''30 seconds''%';"""
    return pinned.cmd([*DB,'-c',q]).stdout.strip()


def release(stage: Path) -> None:
    if (os.geteuid() != 0 or pinned.RU+'/' not in
        pinned.cmd(['ip','-o','-4','addr','show']).stdout or
        not re.fullmatch(r'/run/fi-awg-advisory\.[A-Za-z0-9]{8}',str(stage)) or
        stage.is_symlink() or stage.stat().st_uid != 0 or stage.stat().st_mode & 0o077):
        raise pinned.Blocked('unapproved host or stage')
    initial = pinned.NEW_RELEASE   # Most recent already deployed pinned worker.
    target = pinned.RELEASES/FIX
    original = pinned.root_systemd_dropin(pinned.OVERRIDE)
    running = pinned.show('WorkingDirectory')
    if running not in {str(initial),str(target)} or pinned.show('NeedDaemonReload') != 'no':
        raise pinned.Blocked('existing signed-worker release differs')
    ensure_running(Path(running))
    if (original.count(running.encode()) != 2 or
        original.count(b'WorkingDirectory=')!=1 or original.count(b'ExecStart=')!=2):
        raise pinned.Blocked('existing systemd unit drift')
    # Confirm that this is the currently enabled canonical FI gateway, not a second DB.
    pre=pinned.cmd([*DB,'-c',"""SELECT CASE WHEN
      to_regprocedure('public.awg_controller_enqueue_fi_subscription(uuid,text,bigint)') IS NOT NULL AND
      to_regprocedure('public.website_request_fi_awg_device(text,uuid,text)') IS NOT NULL AND
      EXISTS (SELECT 1 FROM public.vpn_release_flags WHERE feature='vpn_awg_clients' AND enabled)
      THEN 'READY' ELSE 'BLOCKED' END;"""]).stdout.strip()
    if pre != 'READY':
        raise pinned.Blocked('canonical FI SQL contracts missing')
    modules = {Path(p): verified(initial/p,h) for p,h in pinned.SOURCE.items()}
    for p in WORKER_FILES:
        modules[Path(p)] = verified(stage/p,SOURCE_BLOBS[p])
    migration = verified(stage/SQL_FILE,SOURCE_BLOBS[SQL_FILE])
    pinned.OLD, pinned.NEW_RELEASE = initial, target
    pinned.stage_release(stage,modules)
    switched = False
    try:
        if running != str(target):
            switched = True
            load_worker(original.replace(running.encode(),str(target).encode()),target)
        if current_policy() != '2':
            subprocess.run(DB,input=migration,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           check=True,timeout=35)
        if current_policy() != '2':
            raise pinned.Blocked('updated SQL contract unverified')
        ensure_running(target)
    except BaseException:
        if switched:
            load_worker(original,initial)
            print('FI_AWG_WORKER_ROLLBACK=VERIFIED',flush=True)
        raise
    print('FI_AWG_PROBE_ADVISORY=VERIFIED;WORKER=ACTIVE;SQL=VERIFIED',flush=True)


if __name__ == '__main__':
    try:
        with pinned.LOCK.open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
            release(Path(sys.argv[1]))
    except Exception as exc:
        # Never output SQL, secrets, or subprocess diagnostics.
        sys.exit('FI_AWG_PROBE_ADVISORY_BLOCKED='+type(exc).__name__)

#!/usr/bin/env python3
"""Roll out only the tested renewal-selection fix to the approved FI worker.

No new subscriber identity, DB migration, entitlement edits, website restart,
network changes or trust bypass. Roll back the exact previous worker on failure.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys
import time

import fi_awg_unified_subscription_activate as pinned
import fi_awg_probe_advisory_release as advisory
import fi_awg_subscription_runtime_inventory as inv

FIX = inv.BILLING_REFRESH
FILE = "packages/provisioning/src/awg-offline-maintenance.ts"
PIN = inv.BILLING_REFRESH_SOURCE[FILE]
INITIAL = pinned.RELEASES/inv.ADVISORY
TARGET = pinned.RELEASES/FIX


def ready() -> bool:
    gates=inv.fi_subscription_readiness()
    count=int(gates["ACTIVE_LINKED_ENTITLEMENTS"])
    return (count>0 and count==int(gates["LINKED_SIGNED_ACKS"])==
        int(gates["LINKED_ACK_POOL_VERIFIED"]))


def verify_unit(release: Path) -> bytes:
    if (pinned.show("WorkingDirectory")!=str(release) or
        pinned.show("LoadState")!="loaded" or pinned.show("NeedDaemonReload")!="no" or
        pinned.show("UnitFileState")!="enabled" or
        pinned.show("DropInPaths").split()!=[str(pinned.OVERRIDE)]):
        raise pinned.Blocked("existing worker definition not approved")
    base=Path("/etc/systemd/system")/pinned.UNIT
    boot=base.parent/"multi-user.target.wants"/pinned.UNIT
    if pinned.show("FragmentPath")!=str(base) or not boot.is_symlink() or boot.resolve(strict=True)!=base:
        raise pinned.Blocked("boot approval missing")
    if base.is_symlink() or not base.is_file() or base.stat().st_uid!=0 or base.stat().st_mode&0o022:
        raise pinned.Blocked("base unit drift")
    raw=base.read_bytes()
    for required in (b"ConditionPathExists=/root/mnebyvpn-controller/approvals/awg-delivery.enable",
        b"EnvironmentFile=/root/mnebyvpn-controller/config/awg-delivery.env",
        b"ProtectSystem=strict",b"NoNewPrivileges=yes",b"IPAddressDeny=any",b"Restart=no"):
        if raw.count(required)!=1: raise pinned.Blocked("sandbox drift")
    marker=Path("/root/mnebyvpn-controller/approvals/awg-delivery.enable")
    if pinned.trusted(marker,128)!=b"FI217_AWG_WORKER_OWNER_APPROVED_V1\n":
        raise pinned.Blocked("approval missing")
    drop=pinned.root_systemd_dropin(pinned.OVERRIDE)
    actual=re.findall(r"(?:^|[;{]\s*)argv\[\]=([^;]+)",pinned.show("ExecStart"))
    expect="/opt/mnebyvpn-controller/current/bin/node --experimental-strip-types "+str(release/pinned.WORKER)
    if drop.count(str(release).encode())!=2 or len(actual)!=1 or actual[0].strip()!=expect:
        raise pinned.Blocked("worker exec drift")
    return drop


def release(stage: Path) -> None:
    if (os.geteuid()!=0 or pinned.RU+"/" not in pinned.cmd(["ip","-o","-4","addr","show"]).stdout or
        not re.fullmatch(r"/run/fi-awg-billing-refresh\.[A-Za-z0-9]{8}",str(stage)) or
        stage.is_symlink() or stage.stat().st_uid!=0 or stage.stat().st_mode&0o077):
        raise pinned.Blocked("wrong host or stage")
    running=Path(pinned.show("WorkingDirectory"))
    if running not in {INITIAL,TARGET}: raise pinned.Blocked("unexpected running release")
    original=verify_unit(running)
    advisory.ensure_running(running)
    if inv.worker_source(running) not in {"APPROVED_20261216_ADVISORY","APPROVED_20261228_BILLING_REFRESH"}:
        raise pinned.Blocked("worker source drift")
    if not ready(): raise pinned.Blocked("existing subscription coverage incomplete")
    if inv.db_status()["FI_CUSTOMER_RELEASE"]!="true": raise pinned.Blocked("FI release not active")
    if running==TARGET:
        print("FI_AWG_BILLING_REFRESH=ALREADY_ACTIVE",flush=True)
        return
    modules={Path(p):advisory.verified(INITIAL/p,h) for p,h in inv.ADVISORY_SOURCE.items()}
    modules[Path(FILE)]=advisory.verified(stage/FILE,PIN)
    pinned.OLD,pinned.NEW_RELEASE=INITIAL,TARGET
    pinned.stage_release(stage,modules)
    if inv.worker_source(TARGET)!="APPROVED_20261228_BILLING_REFRESH":
        raise pinned.Blocked("candidate source drift")
    try:
        advisory.load_worker(original.replace(str(INITIAL).encode(),str(TARGET).encode()),TARGET)
        verify_unit(TARGET)
        time.sleep(12)
        advisory.ensure_running(TARGET)
        if not ready(): raise pinned.Blocked("subscription coverage regressed")
    except BaseException:
        advisory.load_worker(original,INITIAL)
        verify_unit(INITIAL)
        print("FI_AWG_BILLING_REFRESH_ROLLBACK=VERIFIED",flush=True)
        raise
    print("FI_AWG_BILLING_REFRESH=ACTIVE;ALL_LINKS_READY=true;KEYS_UNCHANGED=true;BILLING_UNCHANGED=true",flush=True)


if __name__=="__main__":
    try:
        fd=pinned.acquire_activation_lock()
        try: release(Path(sys.argv[1]))
        finally: os.close(fd)
    except Exception as exc:
        sys.exit("FI_AWG_BILLING_REFRESH_BLOCKED="+type(exc).__name__)

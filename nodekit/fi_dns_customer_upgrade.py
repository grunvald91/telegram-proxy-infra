#!/usr/bin/env python3
"""Upgrade an already released FI DNS runtime without changing grants or gates."""
import asyncio
import fcntl
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import uuid

from fi_dns_customer_policy import customer_enabled
from fi_dns_guarded_ingress import CONTROLLER, SNAPSHOT
from fi_dns_origin_canary import HOSTS
from fi_dns_signed_grants import load
from fi_dns_ssh_stage import CONTROLLER_PIN, FI, FI_ROOT, host, immutable, private_dir, read, require
from fi_dns_meter_rpc import protected_openssl_meter
from fi_dns_reverse_channel import ReverseTransport

DNS = "mnebyvpn-fi-dns-country.service"
PUBLIC = "mnebyvpn-fi-public-dot.socket"
OLD = Path("/opt/mnebyvpn-fi-dns-customers-v1")
DROP = Path("/etc/systemd/system") / (DNS + ".d") / "20-customer-runtime.conf"
CHANGED = {"fi_dns_customer_policy.py", "fi_dns_metered_dot.py",
           "fi_dns_signed_grants.py", "fi_dns_tls_session.py", "fi_routed_runtime.py"}
PENDING = "upgrade-pending"

def override(directory):
    return ("[Service]\nWorkingDirectory="+str(directory)+"\nExecStart=\nExecStart=/usr/bin/python3 "
            +str(directory)+"/fi_routed_runtime.py\n").encode()

def candidate(stage):
    sha = read(stage/"release-id", 41).decode("ascii").strip()
    require(re.fullmatch(r"[a-f0-9]{40}", sha) is not None, "invalid_release_id")
    return Path("/opt/mnebyvpn-fi-dns-customers-v2-"+sha[:12])

def atomic_replace(path, data, expected):
    require(read(path, 4096)==expected, "override_drift")
    fd, temp = tempfile.mkstemp(prefix=".fi-runtime-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        require(read(path, 4096)==expected, "override_changed")
        os.replace(temp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(temp).unlink(missing_ok=True)

async def meter_open():
    meter=protected_openssl_meter(ReverseTransport(), FI_ROOT/"identity/node-private.pk8",
                                  CONTROLLER, CONTROLLER_PIN)
    require(await meter._apply("reserve", uuid.uuid4(), secrets.token_hex(32))=="DENY_UNKNOWN",
            "meter_not_open_or_unknown_accepted")

def verify(directory):
    from fi_country_stage import active, ctl, deny_unknown, enabled, listeners, wait_local
    wait_local(DNS)
    require(customer_enabled(), "customer_release_not_open")
    require(active(DNS) and enabled(DNS), "country_service_not_active")
    require(str(directory/"fi_routed_runtime.py").encode() in ctl("show", DNS, "-p", "ExecStart", "--value"),
            "unexpected_runtime")
    require(active("mnebyvpn-fi-sni-egress-guard.service") and active("mnebyvpn-fi-sni-routed-v3.service"),
            "https_guard_unavailable")
    require(active(PUBLIC) and enabled(PUBLIC) and listeners(853)==[FI+":853"] and not listeners(853, udp=True),
            "public_socket_drift")
    policy=load(SNAPSHOT, CONTROLLER, CONTROLLER_PIN)
    # Until the controller rollout, never accept a trial grant. Rollback to v1
    # remains possible only while the producer emits the original wire states.
    require(all(g["state"]!="ACTIVE_TRIAL" for g in policy["grants"]), "trial_already_published")
    deny_unknown(HOSTS[0])
    asyncio.run(meter_open())

def restart(directory):
    from fi_country_stage import ctl, enabled, wait_local
    # BindsTo=country.service can stop the public socket on country restart.
    # Restore the already committed socket only, including during rollback.
    require(enabled(PUBLIC), "public_socket_not_enabled")
    ctl("daemon-reload")
    ctl("restart", DNS)
    wait_local(DNS)
    ctl("start", PUBLIC)
    verify(directory)

def install(stage, target):
    private_dir(OLD)
    previous=stage/"baseline"
    incoming=stage/"runtime"
    private_dir(previous); private_dir(incoming)
    names={f.name for f in OLD.glob("*.py")}
    require(len(names)==16 and names=={f.name for f in incoming.glob("*.py")}
            and names=={f.name for f in previous.glob("*.py")}, "unexpected_runtime_inventory")
    private_dir(target, create=True)
    for name in sorted(names):
        old=read(OLD/name, 200000)
        before=read(previous/name, 200000)
        after=read(incoming/name, 200000)
        if name in CHANGED:
            require(old==before and after!=before, "reviewed_module_drift_"+name.replace(".","_"))
            immutable(target/name, after)
        else:
            require(after==before, "unexpected_candidate_change")
            immutable(target/name, old)
    require({f.name for f in target.glob("*.py")}==names, "candidate_inventory_drift")
    subprocess.run(["/usr/bin/python3", "-m", "compileall", "-q", str(target)],
                   check=True, capture_output=True, timeout=15)

def rollback(stage):
    pending=stage/PENDING
    if not pending.exists():
        return
    require(read(pending, 1)==b"1", "invalid_pending_marker")
    target=candidate(stage)
    # Do not revert to a validator unable to read a newly published trial.
    policy=load(SNAPSHOT, CONTROLLER, CONTROLLER_PIN)
    require(all(g["state"]!="ACTIVE_TRIAL" for g in policy["grants"]), "rollback_trial_published")
    current=read(DROP, 4096)
    if current==override(target):
        atomic_replace(DROP, override(OLD), current)
    else:
        require(current==override(OLD), "foreign_override")
    restart(OLD)
    pending.unlink()
    print("FI_TRIAL_RUNTIME_ROLLBACK=PASS", flush=True)

def switch(stage):
    # The candidate is never used until the existing release is healthy.
    target=candidate(stage)
    require(read(DROP, 4096)==override(OLD), "unexpected_previous_override")
    verify(OLD)
    install(stage, target)
    immutable(stage/PENDING, b"1")
    try:
        atomic_replace(DROP, override(target), override(OLD))
        subprocess.run(["systemd-analyze", "verify", DNS], check=True, capture_output=True, timeout=15)
        restart(target)
    except BaseException:
        rollback(stage)
        raise
    print("FI_TRIAL_RUNTIME_LOCAL=PASS", flush=True)

def finalize(stage):
    require(read(stage/PENDING, 1)==b"1", "no_pending_upgrade")
    verify(candidate(stage))
    (stage/PENDING).unlink()
    print("FI_TRIAL_RUNTIME_UPGRADE=PASS", flush=True)

def interrupt(signum, frame):
    raise SystemExit(128+signum)

if __name__=="__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    try:
        host(FI)
        require(len(sys.argv)==3 and re.fullmatch(r"/run/fi-dns-customer-[0-9]+-[0-9]+",sys.argv[2]),
                "invalid_stage")
        stage=Path(sys.argv[2]); private_dir(stage)
        action={"upgrade":switch,"rollback":rollback,"finalize":finalize}.get(sys.argv[1])
        require(action is not None,"invalid_action")
        fd=os.open("/run/lock/mnebyvpn-fi-dns-customer-upgrade.lock",
                   os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            action(stage)
        finally:
            os.close(fd)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        label=str(exc)
        print("FI_TRIAL_RUNTIME_BLOCKED="+(label if re.fullmatch(r"[a-z0-9_]+",label) else type(exc).__name__),
              file=sys.stderr,flush=True)
        sys.exit(2)

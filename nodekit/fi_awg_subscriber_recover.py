"""Start the existing approved FI subscription worker after external pool recovery.

The workflow prepends the existing read-only runtime inventory so the recovery
and verification use the same canonical PostgreSQL checks.
"""
import fcntl
import hashlib
import time

UNIT = "mnebyvpn-awg-delivery.service"
BASE = Path("/etc/systemd/system") / UNIT
DROPIN = BASE.with_name(UNIT + ".d") / "90-isolated-awg-worker.conf"
WANTS = BASE.with_name("multi-user.target.wants") / UNIT
APPROVAL = Path("/root/mnebyvpn-controller/approvals/awg-delivery.enable")
MARKER = b"FI217_AWG_WORKER_OWNER_APPROVED_V1\n"
RELEASE = Path("/opt/mnebyvpn-controller/awg-worker-releases") / CURRENT
NODE = "/opt/mnebyvpn-controller/current/bin/node"
SOURCE = {
    "apps/service/src/awg-controller-delivery-worker.ts": "ca548e7a05ede7109b9dfcb8e0a92399af37f5e2",
    "packages/provisioning/src/awg-device-registration-worker.ts": "e3f0be01038942b4e0785e7e9b8d355480f2dbed",
    "packages/provisioning/src/awg-in-subscription.ts": "fb617bd3886240ffe24694e028f2f2df83783581",
    "packages/provisioning/src/awg-subscriber-material.ts": "2152b16f2f297b80c8749043f5068034c4b93e02",
    "packages/provisioning/src/awg-trusted-ssh-delivery.ts": "516706e898f6e59599172ce3c65d9f2295a4876e",
    "packages/provisioning/src/awg-offline-maintenance.ts": "e8829944ca4d27e1d8b8679efa681f6bb3abe373",
    "packages/provisioning/src/awg-controller-grants.ts": "26723d9cf9b1b4a04103251ec53777fa5af9d21e",
    "packages/provisioning/src/awg-controller-outbox.ts": "0b1c1f0906a0a11be8a1c466fa5eb173bd39906b",
}


def require(condition, phase):
    if not condition:
        raise ValueError(phase)


def property_value(prop):
    return call("systemctl", "show", "-p", prop, "--value", UNIT)


def protected_file(path, mode, phase):
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0
            and (mode is None or stat.S_IMODE(meta.st_mode) == mode)
            and not meta.st_mode & 0o022 and meta.st_nlink == 1
            and 0 < meta.st_size < 125000, phase)
    return path.read_bytes()


def systemd(*args):
    subprocess.run(["systemctl", *args], stdin=subprocess.DEVNULL,
                   capture_output=True, check=True, timeout=30)


def start_worker():
    require(os.geteuid() == 0 and
            "188.120.254.223/" in call("ip", "-o", "-4", "addr", "show"),
            "controller_identity")
    print("FI_AWG_SUB_RECOVERY=CONTROLLER_IDENTIFIED", flush=True)
    require(property_value("NeedDaemonReload") == "no" and
            property_value("FragmentPath") == str(BASE) and
            property_value("DropInPaths") == str(DROPIN) and
            property_value("WorkingDirectory") == str(RELEASE),
            "systemd_release")
    base = protected_file(BASE, None, "unit_file_metadata")
    for line in (b"ConditionPathExists=" + bytes(APPROVAL),
                 b"EnvironmentFile=" + bytes(WORKER), b"ProtectSystem=strict",
                 b"NoNewPrivileges=yes", b"IPAddressDeny=any"):
        require(base.count(line) == 1, "systemd_unit")
    override = protected_file(DROPIN, 0o644, "dropin_file_metadata")
    require(override.count(bytes(RELEASE)) == 2, "systemd_override")
    exec_start = property_value("ExecStart")
    worker_path = str(RELEASE / next(iter(SOURCE)))
    require(exec_start.count("argv[]=") == 1 and
            "argv[]=" + NODE + " --experimental-strip-types " + worker_path in exec_start,
            "systemd_execution")
    for path, digest in SOURCE.items():
        raw = protected_file(RELEASE / path, 0o600, "source_file_metadata")
        header = f"blob {len(raw)}\0".encode()
        require(hashlib.sha1(header + raw).hexdigest() == digest, "approved_source")
    require((RELEASE / "node_modules/pg/package.json").is_file() and
            not (RELEASE / "node_modules").is_symlink(), "pg_dependency")
    print("FI_AWG_SUB_RECOVERY=APPROVED_WORKER_VERIFIED", flush=True)

    worker = keys(WORKER)
    web = keys(WEB)
    seed = worker.get("AWG_INCY_SUBSCRIPTION_SEED", "")
    require(worker.get("MNEBYVPN_AWG_DELIVERY_WORKER") == "enabled" and
            web.get("WEB_FI_AWG_IN_SUBSCRIPTION_ENABLED") == "yes" and
            web.get("WEB_FI_AWG_MATERIAL_ENABLED") == "yes" and
            re.fullmatch(r"[a-f0-9]{64}", seed) is not None and
            hmac.compare_digest(seed, web.get("AWG_INCY_SUBSCRIPTION_SEED", "")) and
            call("docker", "inspect", "-f", "{{.State.Running}}", "mnebyvpn-public-web") == "true",
            "web_worker_config")
    database = db_status()
    require(database["FI_POOL_PROOF"] == "FRESH" and database["FI_CUSTOMER_RELEASE"] == "true",
            "signed_pool_and_release")
    print("FI_AWG_SUB_RECOVERY=FRESH_SIGNED_POOL", flush=True)

    require(protected_file(APPROVAL, 0o600, "approval_file_metadata") == MARKER, "owner_marker")
    require(WANTS.is_symlink() and WANTS.resolve(strict=True) == BASE, "existing_boot_link")
    state = property_value("ActiveState")
    result = property_value("Result")
    require(state in ("active", "inactive", "failed"), "unexpected_active_state")
    print("FI_AWG_SUB_RECOVERY_PREVIOUS_STATE=" + state, flush=True)
    if result in ("success", "exit-code", "signal", "timeout", "oom-kill", "start-limit-hit"):
        print("FI_AWG_SUB_RECOVERY_PREVIOUS_RESULT=" + result, flush=True)
    if state == "failed":
        systemd("reset-failed", UNIT)
    if state != "active":
        systemd("start", UNIT)
    require(property_value("SubState") == "running" and
            int(property_value("MainPID")) > 1, "worker_not_running")
    print("FI_AWG_SUB_RECOVERY=ACTIVE_WITH_BOOT_LINK", flush=True)

    for attempt in range(13):
        require(property_value("SubState") == "running", "worker_stopped")
        counts = fi_subscription_readiness()
        total = int(counts["ACTIVE_LINKED_ENTITLEMENTS"])
        verified = int(counts["LINKED_ACK_FRESH_PROOF"])
        if total > 0 and verified == total:
            break
        if attempt < 12:
            time.sleep(8)
    for key, value in counts.items():
        print(f"FI_AWG_SUB_VISIBILITY_{key}={value}", flush=True)
    for key, value in worker_journal_markers().items():
        print(f"FI_AWG_SUB_LOG_{key}={value}", flush=True)
    require(total > 0 and verified == total, "linked_signed_acknowledgements_pending")
    print("FI_AWG_SUB_RECOVERY=ACTIVE_LINKS_VERIFIED", flush=True)


try:
    with open("/run/lock/mnebyvpn-awg-subscription-cutover.lock", "a", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        start_worker()
except (OSError, ValueError, subprocess.SubprocessError) as error:
    code = str(error) if type(error) is ValueError and re.fullmatch(r"[a-z_]+", str(error)) else type(error).__name__
    print("FI_AWG_SUB_RECOVERY_BLOCKED=" + code, file=sys.stderr)
    sys.exit(2)

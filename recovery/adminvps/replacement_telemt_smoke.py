#!/usr/bin/env python3
"""Bounded loopback-only smoke of independently checked replacement Telemt."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

from clean_stage import PROTECTED, SHA, STATE_ROOT, read_target, validate_target
from install_components import node_ready, safe_dir, safe_manifest
from telemt_stage import config, inspect, check_file, RELEASE


class SmokeError(ValueError):
    pass


def require(predicate, message):
    if not predicate:
        raise SmokeError(message)


def disabled_config(host):
    secret = secrets.token_hex(16)
    data = config(host) + (f'\nsmoke_disabled = "{secret}"\n[access.user_enabled]\nsmoke_disabled = false\n').encode()
    parsed = tomllib.loads(data.decode())
    require(parsed["access"]["users"] == {"smoke_disabled": secret}
            and parsed["access"]["user_enabled"] == {"smoke_disabled": False}
            and parsed["server"]["listeners"] == [{"ip": "127.0.0.1"}]
            and parsed["server"]["api"]["enabled"] is False,
            "Unexpected synthetic configuration")
    return data


def command(runner, args, timeout=8):
    return runner(args, capture_output=True, text=True, timeout=timeout)


def checked(runner, args, timeout=8):
    result = command(runner, args, timeout)
    require(result.returncode == 0, "Host command failed")
    return result.stdout


def listeners(runner):
    # Include both protocols; no UDP listener is expected.
    result = checked(runner, ["ss", "-H", "-lntup"])
    rows = [line.split() for line in result.splitlines() if line.strip()]
    require(all(len(row) >= 6 for row in rows), "Unexpected socket inspection output")
    return rows


def reserved(rows):
    return [row for row in rows if row[4].endswith((":9447", ":9098"))]


def ready(rows, pid):
    require(pid.isdigit() and int(pid) > 0, "Invalid synthetic PID")
    owned = [row for row in rows if re.search(r"\bpid=" + pid + r",", " ".join(row[6:]))]
    require(all(row[0] == "tcp" and row[4] == "127.0.0.1:9447" for row in owned),
            "Unexpected synthetic listener")
    require(all(row in owned for row in reserved(rows)), "Unowned reserved listener")
    return len(owned) == 1


def validate_stage(target, expected, runner):
    validate_target(target)
    require(isinstance(expected, str) and SHA.fullmatch(expected), "Independent binary SHA required")
    interfaces = json.loads(checked(runner, ["ip", "-j", "-4", "addr", "show"]))
    addresses = {entry.get("local") for iface in interfaces for entry in iface.get("addr_info", [])}
    require(not addresses & PROTECTED and target["ssh_ipv4"] in addresses, "Wrong replacement IPv4")
    node = node_ready(STATE_ROOT, target["node_id"])
    host = target["stage_hostname"]
    require(safe_manifest(node / "manifest.json").get("advertise_host") == host, "Wrong node hostname")
    inspect(node, host)
    binary = check_file(node / "telemt-stage" / "telemt", expected, 40_000_000)
    require(binary.startswith(b"\x7fELF"), "Expected ELF binary")
    return binary


def smoke(target, expected, *, runner=subprocess.run, clock=time.monotonic, sleep=time.sleep, base=Path("/opt")):
    binary = validate_stage(target, expected, runner)
    require(not reserved(listeners(runner)), "Synthetic ports already occupied")
    safe_dir(base, private=False)
    mount = checked(runner, ["findmnt", "-n", "-o", "OPTIONS", "-T", str(base)]).strip()
    require(bool(mount) and "noexec" not in mount.split(","), "No executable directory")
    work = Path(tempfile.mkdtemp(prefix="mneby-replacement-telemt-smoke-", dir=base))
    unit = work.name + ".service"
    attempted = False
    try:
        work.chmod(0o755)
        executable, cfg = work / "telemt", work / "config.toml"
        executable.write_bytes(binary)
        executable.chmod(0o555)
        cfg.write_bytes(disabled_config(target["stage_hostname"]))
        cfg.chmod(0o444)
        require("noexec" not in checked(runner, ["findmnt", "-n", "-o", "OPTIONS", "-T", str(executable)]).strip().split(","),
                "Execution blocked")
        flags = ["Type=exec", "DynamicUser=yes", "NoNewPrivileges=yes", "PrivateTmp=yes",
                 "ProtectSystem=strict", "ProtectHome=yes", "RuntimeMaxSec=65s", "TimeoutStopSec=5s",
                 "KillMode=control-group", "MemoryMax=256M", "TasksMax=96",
                 "RuntimeDirectory=" + work.name + "-state",
                 "WorkingDirectory=/run/" + work.name + "-state",
                 "StandardOutput=null", "StandardError=null"]
        attempted = True
        checked(runner, ["systemd-run", "--quiet", "--unit=" + unit] +
                ["--property=" + flag for flag in flags] + [str(executable), str(cfg)], 15)
        deadline = clock() + 45
        while clock() < deadline:
            status = checked(runner, ["systemctl", "show", unit, "--property=ActiveState", "--value"]).strip()
            require(status not in ("failed", "inactive"), "Synthetic unit prematurely stopped")
            pid = checked(runner, ["systemctl", "show", unit, "--property=MainPID", "--value"]).strip()
            if pid.isdigit() and int(pid) > 0 and ready(listeners(runner), pid) and status == "active":
                break
            sleep(1)
        else:
            raise SmokeError("Synthetic startup deadline")
    finally:
        if attempted:
            stop = command(runner, ["systemctl", "stop", unit], 15)
            status = command(runner, ["systemctl", "show", unit, "--property=LoadState,ActiveState,MainPID"])
            fields = dict(line.split("=", 1) for line in status.stdout.splitlines() if "=" in line)
            absent = fields.get("LoadState") == "not-found" and fields.get("MainPID") in (None, "0")
            stopped = (stop.returncode == status.returncode == 0
                       and fields.get("ActiveState") in ("inactive", "failed")
                       and fields.get("MainPID") == "0")
            # Retain files if we cannot prove cleanup; the bounded unit still expires.
            require((absent or stopped) and not reserved(listeners(runner)), "Synthetic cleanup unconfirmed")
        shutil.rmtree(work)
    return {"node_id": target["node_id"], "version": RELEASE, "loopback_startup": True,
            "cleanup_confirmed": True, "public_listener_enabled": False, "users_enabled": False,
            "admin_api_enabled": False, "customer_publication": False}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", type=Path, required=True)
    ap.add_argument("--binary-sha256", required=True)
    args = ap.parse_args()
    try:
        require(os.geteuid() == 0, "Root-only synthetic smoke")
        print(json.dumps(smoke(read_target(args.target), args.binary_sha256), sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print("REPLACEMENT_TELEMT_SMOKE_ERROR=" + type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Bounded, authenticated loopback-only replacement API canary holder."""
import argparse
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from clean_stage import read_target
from install_components import safe_dir
from replacement_telemt_smoke import (SmokeError, require, command, checked,
    listeners, disabled_config, validate_stage)

PROXY = "127.0.0.1:9447"
API = "127.0.0.1:9096"
PORTS = (":9447", ":9096", ":9098")
WRAPPER = b'''#!/bin/sh
set -eu
umask 077
test -n "${CREDENTIALS_DIRECTORY:?}" && test -n "${RUNTIME_DIRECTORY:?}"
/usr/bin/install -m 0600 "$CREDENTIALS_DIRECTORY/telemt.toml" "$RUNTIME_DIRECTORY/config.toml"
exec "$1" "$RUNTIME_DIRECTORY/config.toml"
'''


def api_config(host, token):
    require(isinstance(token, str) and re.fullmatch(r"[0-9a-f]{64}", token), "Invalid ephemeral auth")
    data = disabled_config(host).replace(b'enabled = false\nlisten = "127.0.0.1:9098"',
                                         b'enabled = true\nlisten = "127.0.0.1:9096"')
    data = data.replace(b'read_only = true\n', f'auth_header = "Bearer {token}"\nread_only = false\ngray_action = "drop"\n'.encode())
    c = tomllib.loads(data.decode())
    require(c["server"]["api"] == {"enabled": True, "listen": API, "whitelist": ["127.0.0.1/32"],
                "auth_header": "Bearer " + token, "read_only": False, "gray_action": "drop"}
            and c["server"]["listeners"] == [{"ip": "127.0.0.1"}]
            and set(c["access"]["users"]) == {"smoke_disabled"}
            and c["access"]["user_enabled"] == {"smoke_disabled": False},
            "Unexpected isolated API config")
    return data


def reserved(rows):
    return [row for row in rows if row[4].endswith(PORTS)]


def ready(rows, pid):
    require(pid.isdigit() and int(pid) > 0, "Invalid synthetic PID")
    owned = [row for row in rows if re.search(r"\bpid=" + pid + r",", " ".join(row[6:]))]
    require(all(row[0] == "tcp" and row[4] in (PROXY, API) for row in owned),
            "Unexpected synthetic listener")
    require(all(row in owned for row in reserved(rows)), "Unowned reserved listener")
    return len(owned) == 2 and {row[4] for row in owned} == {PROXY, API}


def hold(target, expected, token, *, notify, done, runner=subprocess.run,
         clock=time.monotonic, sleep=time.sleep, base=Path("/opt")):
    binary = validate_stage(target, expected, runner)
    require(not reserved(listeners(runner)), "Synthetic ports already occupied")
    safe_dir(base, private=False)
    mount = checked(runner, ["findmnt", "-n", "-o", "OPTIONS", "-T", str(base)]).strip()
    require(mount and "noexec" not in mount.split(","), "No executable directory")
    work = Path(tempfile.mkdtemp(prefix="mneby-replacement-telemt-api-", dir=base))
    unit = work.name + ".service"
    attempted = False
    try:
        work.chmod(0o755)
        executable, cfg, wrapper = work / "telemt", work / "config.toml", work / "wrapper"
        executable.write_bytes(binary); executable.chmod(0o555)
        fd = os.open(cfg, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(api_config(target["stage_hostname"], token))
        wrapper.write_bytes(WRAPPER); wrapper.chmod(0o555)
        flags = ["Type=exec", "DynamicUser=yes", "NoNewPrivileges=yes", "PrivateTmp=yes",
                 "ProtectSystem=strict", "ProtectHome=yes", "RuntimeMaxSec=160s", "TimeoutStopSec=5s",
                 "KillMode=control-group", "MemoryMax=256M", "TasksMax=96", "UMask=0077",
                 "RuntimeDirectory=" + work.name + "-state",
                 "WorkingDirectory=/run/" + work.name + "-state",
                 "LoadCredential=telemt.toml:" + str(cfg),
                 "StandardOutput=null", "StandardError=null"]
        attempted = True
        checked(runner, ["systemd-run", "--quiet", "--unit=" + unit] +
                ["--property=" + flag for flag in flags] + [str(wrapper), str(executable)], 15)
        # PID may initially belong to the static wrapper, which execs the binary.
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
        notify()
        require(done(), "Synthetic controller result not confirmed")
        require(ready(listeners(runner), pid), "Synthetic listeners changed")
    finally:
        if attempted:
            stop = command(runner, ["systemctl", "stop", unit], 15)
            status = command(runner, ["systemctl", "show", unit, "--property=LoadState,ActiveState,MainPID"])
            fields = dict(line.split("=", 1) for line in status.stdout.splitlines() if "=" in line)
            absent = fields.get("LoadState") == "not-found" and fields.get("MainPID") in (None, "0")
            stopped = stop.returncode == status.returncode == 0 and fields.get("ActiveState") in ("inactive", "failed") and fields.get("MainPID") == "0"
            require((absent or stopped) and not reserved(listeners(runner)), "Synthetic cleanup unconfirmed")
        shutil.rmtree(work)
    return {"loopback_only": True, "cleanup_confirmed": True, "customer_publication": False}


def read_line(timeout):
    require(bool(select.select([sys.stdin], [], [], timeout)[0]), "Controller deadline")
    return sys.stdin.readline(128).rstrip("\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", type=Path, required=True)
    ap.add_argument("--binary-sha256", required=True)
    args = ap.parse_args()
    try:
        require(os.geteuid() == 0, "Root-only synthetic holder")
        token = read_line(10)
        result = hold(read_target(args.target), args.binary_sha256, token,
                      notify=lambda: print("TELEMT_API_READY", flush=True),
                      done=lambda: read_line(90) == "TELEMT_API_DONE")
        print(json.dumps(result, sort_keys=True), flush=True)
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print("REPLACEMENT_TELEMT_API_ERROR=" + type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

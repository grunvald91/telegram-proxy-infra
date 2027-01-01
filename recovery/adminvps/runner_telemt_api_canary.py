#!/usr/bin/env python3
"""One ephemeral SSH Unix-socket forward and authenticated canary transaction."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import subprocess
import sys
import tempfile
import time
from clean_stage import SHA, read_target

HERE = Path(__file__).resolve().parent
EXPECTED = {"synthetic_create": True, "expiration_verified": True, "synthetic_revoke": True,
            "customer_publication": False, "wrong_authorization_rejected": True}
CLEAN = {"loopback_only": True, "cleanup_confirmed": True, "customer_publication": False}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_line(stream, timeout):
    deadline = time.monotonic() + timeout
    data = bytearray()
    while len(data) < 4096:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([stream], [], [], remaining)[0], "SSH canary timeout")
        part = os.read(stream.fileno(), 1)
        require(part, "SSH canary ended")
        if part == b"\n":
            return bytes(data)
        data.extend(part)
    raise ValueError("SSH canary oversized output")


def private_socket(path):
    s = path.lstat()
    require(stat.S_ISSOCK(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077,
            "SSH private Unix socket not owned")


def ssh_command(target, key, known, remote, digest, socket):
    require(re.fullmatch(r"/run/mneby-clean-telemt\.[A-Za-z0-9]{8}", remote) and
            SHA.fullmatch(digest), "Unsafe selected candidate")
    require(str(socket).startswith("/") and len(str(socket)) <= 100 and
            re.fullmatch(r"[A-Za-z0-9_./-]+", str(socket)), "Unsafe socket path")
    return ["ssh", "-T", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityFile=" + str(key), "-o", "StrictHostKeyChecking=yes",
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UserKnownHostsFile=" + str(known),
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
            "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=no", "-o", "ControlMaster=no",
            "-o", "ProxyCommand=none", "-o", "ConnectTimeout=15", "-o", "ExitOnForwardFailure=yes",
            "-o", "StreamLocalBindMask=0177", "-o", "StreamLocalBindUnlink=no",
            "-L", str(socket) + ":127.0.0.1:9096", "root@" + target["ssh_ipv4"],
            "python3 -B " + remote + "/replacement_telemt_api_smoke.py --target " + remote +
            "/target.json --binary-sha256 " + digest]


def run(target, key, known, remote, digest):
    token = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="mneby-telemt-api-") as work:
        socket = Path(work) / "a.sock"
        args = ssh_command(target, key, known, remote, digest, socket)
        p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, bufsize=0)
        try:
            p.stdin.write(token.encode() + b"\n")
            require(read_line(p.stdout, 65) == b"TELEMT_API_READY", "Wrong remote readiness")
            private_socket(socket)
            env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/tmp"),
                   "CANARY_TELEMT_TOKEN": token, "CANARY_TELEMT_SOCKET": str(socket)}
            result = subprocess.run(["node", "--experimental-strip-types",
                    str(HERE / "controller_telemt_canary_cli.mjs")],
                    env=env, capture_output=True, timeout=75)
            require(result.returncode == 0 and len(result.stdout) <= 4096 and
                    json.loads(result.stdout) == EXPECTED, "Controller canary unverified")
            p.stdin.write(b"TELEMT_API_DONE\n")
            require(json.loads(read_line(p.stdout, 20)) == CLEAN, "Remote cleanup unverified")
            p.stdin.close()
            require(p.wait(timeout=10) == 0, "Remote canary failed")
        finally:
            if p.poll() is None:
                try:
                    # EOF commands the holder to fail and clean its own bounded unit.
                    p.stdin.close()
                    p.wait(timeout=25)
                except (OSError, subprocess.TimeoutExpired):
                    p.kill()
                    p.wait(timeout=5)
    return EXPECTED | CLEAN


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for field in ("target", "key", "known"):
        ap.add_argument("--" + field, type=Path, required=True)
    ap.add_argument("--remote", required=True)
    ap.add_argument("--binary-sha256", required=True)
    a = ap.parse_args()
    try:
        print(json.dumps(run(read_target(a.target), a.key, a.known, a.remote, a.binary_sha256), sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("REPLACEMENT_TELEMT_API_CANARY_BLOCKED=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

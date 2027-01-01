#!/usr/bin/env python3
"""Read only the active RU188 personal DNS policy, export normalized domains.
Run this Git-reviewed source over SSH stdin, never execute old host scripts.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

SERVICE = "mnebydns-personal-dot-private"
POLICY = "MNEBYDNS_PERSONAL_DOT_ROUTE_POLICY_FILE"
DIGEST = "MNEBYDNS_PERSONAL_DOT_ROUTE_POLICY_SHA256"
MOUNT = "/run/mnebydns-personal"
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
DIRECT = ("example.org", "api.telegram.org", "t.me", "dns.mnebyvpn.site")
CONTROLS = ("chatgpt.com", "auth.openai.com", "www.youtube.com", "a.googlevideo.com",
            "gemini.google.com", "flow.google", "claude.ai", "x.com")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def hostname(name):
    require(isinstance(name, str) and len(name) <= 253 and HOST.fullmatch(name), "invalid hostname")
    require(name.rsplit(".", 1)[1] not in {"localhost", "local", "internal", "test", "invalid", "example",
            "onion", "arpa", "lan", "home", "corp"} and any(ch.isalpha() for ch in name.rsplit(".",1)[1]),
            "unsafe hostname")
    require(name != "mnebyvpn.site" and not name.endswith(".mnebyvpn.site"), "own service route")
    return name


def normalize(raw, expected):
    require(isinstance(raw, bytes) and 1 <= len(raw) <= 700000, "invalid policy size")
    require(isinstance(expected, str) and HEX.fullmatch(expected)
            and hashlib.sha256(raw).hexdigest() == expected, "policy digest mismatch")
    rules = json.loads(raw)
    require(type(rules) is list and 1 <= len(rules) <= 30000 and
            all(isinstance(x, str) for x in rules), "invalid policy list")
    exact, families = set(), set()
    for name in rules:
        if name.startswith("*."):
            families.add(hostname(name[2:]))
        else:
            exact.add(hostname(name))
    # Existing policy ABI has explicit root + wildcard; an unpaired wildcard
    # would broaden semantics in the replacement's exact/family renderer.
    require(families <= exact, "wildcard lacks explicit root")
    require(len(exact - families) >= 262 and len(families) >= 75, "partial policy")
    def covered(name):
        return name in exact or any(name == root or name.endswith("." + root) for root in families)
    require(all(covered(name) for name in CONTROLS), "missing known active domains")
    require(not any(covered(name) for name in DIRECT), "unexpected direct route")
    # Roots remain in exact as observed; removing them would discard an explicit
    # runtime rule, although the family matcher also covers them.
    catalog = {"exact": sorted(exact), "families": sorted(families)}
    return {"schema_version": 1, "source": "ru188-active-personal-dns-policy",
            "source_policy_sha256": expected,
            "canonical_policy_sha256": hashlib.sha256(canonical(sorted(set(rules)))).hexdigest(),
            "catalog_sha256": hashlib.sha256(canonical(catalog)).hexdigest(),
            "catalog": catalog}


def inspect(runner=subprocess.run):
    p = runner(["/usr/bin/docker", "inspect", "--type", "container", SERVICE],
               capture_output=True, timeout=15, check=True)
    require(0 < len(p.stdout) <= 2000000, "inspect bound")
    rows = json.loads(p.stdout)
    require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict, "unexpected inspect")
    c = rows[0]
    require(c["Name"] == "/" + SERVICE and c["State"]["Running"] is True and HEX.fullmatch(c["Id"]),
            "source is not running")
    env = {}
    for item in c["Config"]["Env"]:
        key, sep, value = item.partition("=")
        if key in (POLICY, DIGEST):
            require(sep and key not in env, "duplicate policy field")
            env[key] = value
    require(set(env) == {POLICY, DIGEST} and HEX.fullmatch(env[DIGEST]), "missing policy identity")
    policy = Path(env[POLICY])
    require(policy.parent == Path(MOUNT) and re.fullmatch(r"policy[A-Za-z0-9_.-]*\.json", policy.name),
            "unexpected policy path")
    mounts = [m for m in c["Mounts"] if m["Destination"] == MOUNT]
    require(len(mounts) == 1 and mounts[0]["Type"] == "bind" and mounts[0]["RW"] is False,
            "unexpected policy mount")
    base = Path(mounts[0]["Source"])
    require(base != Path("/etc/mnebydns") and base.is_relative_to("/etc/mnebydns") and
            base.resolve() == base, "unsafe policy base")
    return c["Id"], base / policy.name, env[DIGEST]


def read_policy(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, 1001) and not info.st_mode & 0o022
                and 1 <= info.st_size <= 700000, "unsafe policy file")
        data = file.read(700001)
    require(len(data) == info.st_size, "policy size changed")
    return data


def export(*, inspect_source=inspect, read=read_policy):
    before = inspect_source()
    raw = read(before[1])
    result = normalize(raw, before[2])
    require(inspect_source() == before and read(before[1]) == raw, "active policy changed")
    return result


def main():
    try:
        require(os.geteuid() == 0, "source reader requires existing trusted SSH identity")
        sys.stdout.buffer.write(canonical(export()))
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("RU188_CATALOG_READONLY_BLOCKED=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

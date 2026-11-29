#!/usr/bin/env python3
"""FI WEB proxy live backend smoke. Temporary files, transient unit and scoped inbound drop."""
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

STAGE = Path("/opt/mnebyvpn-fi-webproxy-stage")
NAMES = ("tproxy-server", "mtproto-proxy")

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def protected(path, directory=False):
    s = path.lstat()
    require((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
            and s.st_uid == 0 and not s.st_mode & 0o022, "unsafe staged object")
    return s

def read_stage():
    protected(STAGE, True)
    p = STAGE / "manifest.json"
    require(0 < protected(p).st_size <= 1024, "manifest size")
    manifest = json.loads(p.read_text())
    require(set(manifest) == set(NAMES), "manifest names")
    blobs = {}
    for name in NAMES:
        p = STAGE / name
        s = protected(p)
        require(0 < s.st_size <= 64*1024*1024 and s.st_mode & 0o111, "binary size/mode")
        blob = p.read_bytes()
        require(hashlib.sha256(blob).hexdigest() == manifest[name], "binary hash mismatch")
        blobs[name] = blob
    return blobs

def run(args, timeout=10):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)

def get_official(name):
    url = {"proxy-secret":"https://core.telegram.org/getProxySecret",
           "proxy-multi.conf":"https://core.telegram.org/getProxyConfig"}[name]
    with urllib.request.urlopen(url, timeout=12) as r:
        require(r.status == 200 and r.geturl() == url, "unexpected upstream response")
        data = r.read(65537)
    require(0 < len(data) <= 65536, "invalid upstream config size")
    return data

def config(work, secret):
    return {"public_hostname":"webproxy-smoke.invalid", "base_path":"smoke",
            "listen":"127.0.0.1:18084", "admin_listen":"127.0.0.1:18085",
            "public_upstream":"http://127.0.0.1:18082",
            "token_key_file":str(work/"token.key"), "static_routes":"exact",
            "profiles_file":str(work/"profiles.json")}, {
            "profiles":[{"name":"smoke","secret":secret,"backend":"127.0.0.1:12399","carrier_mode":"https"}]}

def put(path, data, mode=0o444):
    path.write_bytes(data)
    path.chmod(mode)

def local_http(port, path):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            "http://127.0.0.1:"+str(port)+path, timeout=1) as r:
            return r.status == 200
    except Exception:
        return False

def wait_http(proc, port, path):
    for _ in range(25):
        if proc.poll() is not None:
            return False
        if local_http(port, path):
            return True
        time.sleep(0.4)
    return False

def ready_targets(body):
    matches = re.findall(r"(?m)^total_ready_targets\t([0-9]+)\r?$", body)
    return int(matches[0]) if len(matches) == 1 else 0

def live_backend_ready(proc):
    for _ in range(35):
        if proc.poll() is not None: return False
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open("http://127.0.0.1:18889/stats", timeout=1) as r:
                if r.status == 200 and ready_targets(r.read(1048577).decode("ascii", errors="replace")) > 0: return True
        except (OSError, ValueError): pass
        time.sleep(0.6)
    return False

def child(work):
    # External egress is available; parent installed a scoped inbound drop before launch.
    require(os.geteuid() != 0, "unexpected root in smoke")
    require(set(os.listdir("/sys/class/net")) != {"lo"}, "no external network")
    for name in NAMES:
        p = run(["ldd", str(work/name)])
        output = p.stdout + p.stderr
        require("not found" not in output and
                (p.returncode == 0 or "not a dynamic executable" in output or "statically linked" in output),
                "runtime dependency check failed")
        print(name.upper().replace("-", "_")+"_DEPENDENCIES=PASS", flush=True)
    private = Path(tempfile.mkdtemp(prefix='webproxy-smoke-'))
    secret = secrets.token_hex(16)
    cfg, profiles = config(private, secret)
    put(private/'config.json', json.dumps(cfg).encode(), 0o400)
    put(private/'profiles.json', json.dumps(profiles).encode(), 0o400)
    put(private/'token.key', secrets.token_bytes(32), 0o400)
    p = run([str(work/'tproxy-server'),'-config',str(private/'config.json'),
             '-profiles-file',str(private/'profiles.json'),'-check'])
    require(p.returncode == 0, "WEB configuration check failed")
    print("FI_WEB_CONFIG_CHECK=PASS", flush=True)
    proxy = web = None
    log = (private/"backend.log").open("w+b")
    try:
        # A newly generated synthetic credential is never published.
        proxy = subprocess.Popen([str(work/"mtproto-proxy"), "-p", "18889",
             "-H", "12399", "-S", secret, "--aes-pwd", str(work/"proxy-secret"),
             str(work/"proxy-multi.conf"), "--http-stats", "-M", "1", "-C", "64"],
             stdout=subprocess.DEVNULL, stderr=log)
        mt_ok = wait_http(proxy, 18889, "/stats")
        print("FI_MTPROXY_PRIVATE_STATS="+("PASS" if mt_ok else "FAIL"), flush=True)
        targets_ok = mt_ok and live_backend_ready(proxy)
        if not targets_ok:
            log.seek(0)
            diagnostic = log.read(32768).decode("utf-8", errors="replace").lower()
            kind = ("EXITED" if proxy.poll() is not None else "RUNNING")
            print("FI_MTPROXY_PROCESS="+kind, flush=True)
            for label, terms in (("NETWORK", ("network is unreachable","cannot find local ip","no local ip")), ("PERMISSION", ("permission denied","operation not permitted")), ("CONFIG", ("configuration file","cannot read","invalid config")), ("DISCONNECT", ("disconnected from rpc middle-end",))):
                if any(term in diagnostic for term in terms): print("FI_MTPROXY_DIAG="+label, flush=True)
        print("FI_MTPROXY_TELEGRAM_TARGETS="+("PASS" if targets_ok else "FAIL"), flush=True)
        web = subprocess.Popen([str(work/"tproxy-server"), "-config", str(private/"config.json")],
             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        web_ok = wait_http(web, 18085, "/healthz") and local_http(18085, "/readyz")
        print("FI_WEB_PRIVATE_READINESS="+("PASS" if web_ok else "FAIL"), flush=True)
        require(mt_ok and targets_ok and web_ok, "live service smoke failed")
    finally:
        for p in (web, proxy):
            if p is not None and p.poll() is None:
                p.terminate()
                try: p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=3)
        log.close()

def smoke():
    require(os.geteuid() == 0, "root required to create transient sandbox")
    blobs = read_stage()
    work = Path(tempfile.mkdtemp(prefix="mnebyvpn-fi-web-smoke-", dir="/opt"))
    unit = work.name + ".service"
    table = "fi_web_smoke_" + secrets.token_hex(8)
    firewall = False
    try:
        # Never use test ports already owned by another process.
        for port in (12399, 18889, 18084, 18085):
            p = run(["ss", "-H", "-lnt", "sport = :"+str(port)])
            require(p.returncode == 0 and not p.stdout.strip(), "test port occupied")
        rules = "table inet "+table+" { chain inbound { type filter hook input priority -20; policy accept; iifname != \"lo\" tcp dport { 12399, 18889, 18084, 18085 } drop; } }\n"
        p = subprocess.run(["nft", "-f", "-"], input=rules, capture_output=True, text=True, timeout=10)
        require(p.returncode == 0, "test firewall failed")
        firewall = True
        require(run(["nft", "list", "table", "inet", table]).returncode == 0, "test firewall missing")
        print("FI_WEBPROXY_TEST_PORTS_PROTECTED=PASS", flush=True)
        work.chmod(0o755)
        for name, data in blobs.items(): put(work/name, data, 0o555)
        for name in ("proxy-secret", "proxy-multi.conf"): put(work/name, get_official(name))
        put(work/"smoke.py", Path(__file__).read_bytes())
        result = run(["systemd-run", "--quiet", "--wait", "--pipe", "--unit="+unit,
            "--property=DynamicUser=yes",
            "--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
            "--property=RuntimeMaxSec=100s", "--property=TimeoutStopSec=5s",
            "--property=KillMode=control-group", "--property=MemoryMax=256M",
            "--property=TasksMax=96", "--property=WorkingDirectory=/tmp",
            "/usr/bin/python3", str(work/"smoke.py"), "--child", str(work)], timeout=115)
        allowed = {"TPROXY_SERVER_DEPENDENCIES=PASS","MTPROTO_PROXY_DEPENDENCIES=PASS",
                   "FI_WEB_CONFIG_CHECK=PASS","FI_MTPROXY_PRIVATE_STATS=PASS",
                   "FI_MTPROXY_PRIVATE_STATS=FAIL","FI_MTPROXY_TELEGRAM_TARGETS=PASS",
                   "FI_MTPROXY_TELEGRAM_TARGETS=FAIL","FI_WEB_PRIVATE_READINESS=PASS",
                   "FI_MTPROXY_PROCESS=EXITED","FI_MTPROXY_PROCESS=RUNNING",
                   "FI_MTPROXY_DIAG=NETWORK","FI_MTPROXY_DIAG=PERMISSION",
                   "FI_MTPROXY_DIAG=CONFIG","FI_MTPROXY_DIAG=DISCONNECT",
                   "FI_WEB_PRIVATE_READINESS=FAIL","FI_WEBPROXY_SMOKE_ERROR"}
        for line in result.stdout.splitlines():
            if line in allowed: print(line, flush=True)
        require(result.returncode == 0, "sandbox failure")
    finally:
        run(["systemctl", "stop", unit])
        state = run(["systemctl", "show", unit, "--property=ActiveState", "--value"])
        require(state.stdout.strip() in ("inactive","failed") or (state.returncode != 0 and "not found" in state.stderr.lower()), "transient unit still active; keep port protection")
        if firewall:
            require(run(["nft", "delete", "table", "inet", table]).returncode == 0, "test firewall cleanup failed")
        shutil.rmtree(work)
        print("FI_WEBPROXY_SMOKE_CLEANUP=PASS", flush=True)
    print("FI_WEBPROXY_LIVE_BACKEND_SMOKE=PASS")
    print("FI_WEBPROXY_PUBLIC_ROUTE_ENABLED=false")

def self_test():
    c,p = config(Path("/opt/test"), "a"*32)
    assert c["listen"] == "127.0.0.1:18084" and c["admin_listen"] == "127.0.0.1:18085"
    assert p["profiles"][0]["backend"] == "127.0.0.1:12399"
    assert p["profiles"][0]["secret"] == "a"*32
    assert ready_targets("total_ready_targets\t2\n") == 2
    assert ready_targets("total_ready_targets\t0\n") == 0
    assert ready_targets("total_ready_targets\t2\ntotal_ready_targets\t1\n") == 0
    assert ready_targets("unrelated\t5") == 0

if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--self-test"]: self_test()
        elif sys.argv[1:] == ["--smoke"]: smoke()
        elif len(sys.argv) == 3 and sys.argv[1] == "--child": child(Path(sys.argv[2]))
        else: raise ValueError("mode")
    except Exception:
        print("FI_WEBPROXY_SMOKE_ERROR", flush=True)
        sys.exit(2)

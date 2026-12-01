#!/usr/bin/env python3
"""Isolated regional CoreDNS TLS switch and application-level health proof.

Only a separately installed, exact Nodekit canary unit on an unpublished
node is authorized. No changes to existing CoreDNS, nginx, public listeners
or customer policy. The production certificate delivery path is separate.
"""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import struct
import subprocess
import sys
import time

if __name__ == "__main__":
    install = Path("/opt/mnebyvpn-nodekit/acme-runtime")
    if (Path(__file__) != install / "acme_coredns_canary.py"
            or install.resolve() != install or os.geteuid() != 0):
        raise SystemExit(2)
    for path in (install, *install.iterdir()):
        meta = path.lstat()
        if (meta.st_uid != 0 or meta.st_mode & 0o022
                or (path == install and not stat.S_ISDIR(meta.st_mode))
                or (path != install and not stat.S_ISREG(meta.st_mode))):
            raise SystemExit(2)
    sys.path.insert(0, str(install))

import acme_exchange as ex
import acme_local_csr as local
import acme_tls_install as tls
import dns_writer as writer

PORT = 18853
BINARY = Path("/opt/coredns/coredns")
UNIT_PATH = Path("/etc/systemd/system/mnebyvpn-nodekit-wildcard-canary@.service")
UNIT = """[Unit]
Description=MNEBYVPN isolated wildcard DoT canary (%i)
After=network.target

[Service]
Type=exec
User=root
UMask=0077
ExecStart=/opt/coredns/coredns -conf /var/lib/mnebyvpn-nodekit/%i/wildcard-tls/coredns/Corefile
Restart=no
TimeoutStartSec=15s
TimeoutStopSec=15s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET
CapabilityBoundingSet=
"""
CAFILE = "/etc/ssl/certs/ca-certificates.crt"


class CanaryError(ValueError):
    pass


def checked_ip(value):
    if not isinstance(value, str):
        raise CanaryError("Expected reviewed IPv4")
    address = ipaddress.IPv4Address(value)
    if str(address) != value or not address.is_global or address.is_multicast:
        raise CanaryError("Expected canonical public IPv4")
    return value


def unit_name(node):
    if not tls.tls_stage.NODE_ID.fullmatch(node.name) or node.name.endswith("-"):
        raise CanaryError("Invalid unit node identifier")
    return "mnebyvpn-nodekit-wildcard-canary@" + node.name + ".service"


def trusted_file(path, limit):
    if not path.is_absolute() or path.resolve() != path:
        raise CanaryError("Noncanonical trusted file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                or meta.st_nlink != 1 or meta.st_mode & 0o022 or not 1 <= meta.st_size <= limit):
            raise CanaryError("Unsafe trusted file")
        data = stream.read(limit + 1)
        if len(data) != meta.st_size:
            raise CanaryError("Trusted file changed")
        return data


def verify_binary(node):
    manifest = local.read_json(node / "components-manifest.json", 50000)
    expected = manifest["binaries"]["coredns"]["sha256"]
    if not ex.hex_digest(expected) or local.sha(trusted_file(BINARY, 100*1024*1024)) != expected:
        raise CanaryError("CoreDNS binary differs from staged component")


def systemctl(*args):
    return subprocess.run(["/usr/bin/systemctl", *args], check=True,
                          capture_output=True, timeout=30,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).stdout.decode("ascii")


def status(node, *, run=systemctl):
    if trusted_file(UNIT_PATH, 8192) != UNIT.encode():
        raise CanaryError("Unreviewed service unit")
    name = unit_name(node)
    fields = ("LoadState", "FragmentPath", "DropInPaths", "ActiveState",
              "SubState", "MainPID", "UnitFileState", "NeedDaemonReload")
    raw = run("show", name, *("--property=" + key for key in fields))
    rows = raw.splitlines()
    if any("=" not in row for row in rows):
        raise CanaryError("Unexpected systemd response")
    values = dict(row.split("=", 1) for row in rows)
    if (len(rows) != len(fields) or set(values) != set(fields)
            or values["LoadState"] != "loaded"
            or values["FragmentPath"] != str(UNIT_PATH)
            or values["DropInPaths"] != "" or values["NeedDaemonReload"] != "no"
            or values["UnitFileState"] not in ("static", "disabled")
            or not values["MainPID"].isdigit()):
        raise CanaryError("Unexpected systemd unit or configuration")
    if values["ActiveState"] == "active" and values["SubState"] == "running":
        if int(values["MainPID"]) <= 1:
            raise CanaryError("Missing CoreDNS process")
        return "running"
    if values["ActiveState"] in ("inactive", "failed") and values["MainPID"] == "0":
        return "stopped"
    raise CanaryError("Unconfirmed CoreDNS state")


def free_port():
    # Bind only the dedicated loopback port. Never kill its owner.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", PORT))


def corefile(generation):
    generation = Path(generation)
    if (not generation.is_absolute() or generation.resolve() != generation
            or not ex.hex_digest(generation.name)
            or any(c.isspace() for c in str(generation))):
        raise CanaryError("Unsafe immutable TLS directory")
    return (
        "# Isolated Nodekit wildcard TLS canary; no public bind or routes.\n"
        "tls://.:18853 {\n"
        "  bind 127.0.0.1\n"
        f"  tls {generation / 'fullchain.pem'} {generation / 'privkey.pem'}\n"
        "  errors\n"
        "  forward . tls://1.1.1.1 tls://1.0.0.1 {\n"
        "    tls_servername cloudflare-dns.com\n"
        "    health_check 5s\n"
        "  }\n"
        "}\n"
    ).encode()


def put_corefile(node, generation):
    store = node / tls.STORE
    local.private_dir(store)
    path = store / "coredns"
    path.mkdir(mode=0o700, exist_ok=True)
    local.private_dir(path)
    local.fsync_dir(store)
    dest = path / "Corefile"
    if dest.exists() or dest.is_symlink():
        local.private_read(dest, 16384)
    tmp = path / (".corefile-" + secrets.token_hex(12))
    try:
        local.write_new(tmp, corefile(generation))
        os.replace(tmp, dest)
        local.fsync_dir(path)
    finally:
        tmp.unlink(missing_ok=True)


def wire_name(host):
    if not isinstance(host, str) or len(host) > 253:
        raise CanaryError("Invalid probe name")
    labels = host.split(".")
    if any(not label or len(label) > 63 or not label.isascii()
           or not all(c.isalnum() or c == "-" for c in label) for label in labels):
        raise CanaryError("Invalid probe labels")
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\0"


def read_name(packet, start):
    labels = []
    pos = start
    end = None
    seen = set()
    for _ in range(128):
        if pos >= len(packet) or pos in seen:
            raise CanaryError("Invalid DNS name compression")
        seen.add(pos)
        n = packet[pos]
        if n & 0xc0 == 0xc0:
            if pos + 1 >= len(packet):
                raise CanaryError("Truncated DNS pointer")
            target = ((n & 0x3f) << 8) | packet[pos+1]
            if target < 12 or target >= pos:
                raise CanaryError("Invalid DNS pointer")
            if end is None:
                end = pos + 2
            pos = target
            continue
        if n & 0xc0 or pos + 1 + n > len(packet):
            raise CanaryError("Invalid DNS label")
        pos += 1
        if n == 0:
            result = ".".join(labels).lower()
            if len(result) > 253:
                raise CanaryError("Oversized DNS name")
            return result, end if end is not None else pos
        label = packet[pos:pos+n].decode("ascii")
        # A wire label containing a literal dot must not be interpreted
        # as two separate labels by the textual equality check below.
        if not label.isascii() or not all(c.isalnum() or c == "-" for c in label):
            raise CanaryError("Unexpected DNS label characters")
        labels.append(label)
        pos += n
    raise CanaryError("Excessive DNS name depth")


def parse_answer(packet, query_id, host, expected_ip):
    if not 12 <= len(packet) <= 4096:
        raise CanaryError("Invalid DNS response size")
    ident, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", packet)
    if (ident != query_id or flags & 0x8180 != 0x8180 or flags & 0x7a4f
            or qd != 1 or not 1 <= an <= 16 or ns or ar):
        raise CanaryError("Unexpected DNS response header")
    question, offset = read_name(packet, 12)
    if question != host or packet[offset:offset+4] != b"\0\1\0\1":
        raise CanaryError("DNS question mismatch")
    offset += 4
    addresses = set()
    for _ in range(an):
        owner, offset = read_name(packet, offset)
        if offset + 10 > len(packet):
            raise CanaryError("Truncated DNS record")
        kind, klass, _, size = struct.unpack_from(">HHIH", packet, offset)
        offset += 10
        if (owner != host or kind != 1 or klass != 1 or size != 4
                or offset+size > len(packet)):
            raise CanaryError("Unexpected DNS answer or alias")
        addresses.add(socket.inet_ntoa(packet[offset:offset+size]))
        offset += size
    if offset != len(packet) or addresses != {expected_ip}:
        raise CanaryError("DNS result differs from approved intent")


def receive(sock, size, *, deadline=None):
    deadline = time.monotonic() + 4 if deadline is None else deadline
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CanaryError("DNS TLS receive deadline exceeded")
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise CanaryError("Truncated TLS DNS stream")
        data.extend(chunk)
    return bytes(data)


def probe(host, ip, leaf_sha):
    context = ssl.create_default_context(cafile=CAFILE)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    query_id = secrets.randbelow(65536)
    wire = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + wire_name(host) + b"\0\1\0\1"
    with socket.create_connection(("127.0.0.1", PORT), timeout=4) as connection:
        with context.wrap_socket(connection, server_hostname=host) as stream:
            stream.settimeout(4)
            if local.sha(stream.getpeercert(binary_form=True)) != leaf_sha:
                raise CanaryError("Served TLS leaf differs from selected generation")
            stream.sendall(struct.pack(">H", len(wire)) + wire)
            deadline = time.monotonic() + 4
            size = struct.unpack(">H", receive(stream, 2, deadline=deadline))[0]
            if not 12 <= size <= 4096:
                raise CanaryError("Invalid DNS frame length")
            parse_answer(receive(stream, size, deadline=deadline), query_id, host, ip)


def callback(node, identity, base_ip, wildcard_ip, *, run=systemctl, health=probe,
             port_check=free_port, pause=time.sleep):
    base_ip, wildcard_ip = checked_ip(base_ip), checked_ip(wildcard_ip)
    host = identity["hostname"]
    name = unit_name(node)
    def reload_verify(generation, record):
        current = status(node, run=run)
        if generation is None:
            if current == "running":
                run("stop", name)
            if status(node, run=run) != "stopped":
                return False
            port_check()
            return True
        verify_binary(node)
        if (generation != node / tls.STORE / "generations" / record["certificate_sha256"]
                or record["hostname"] != host or not ex.hex_digest(record["leaf_sha256"])):
            raise CanaryError("Unexpected service generation")
        if current == "stopped":
            port_check()
        put_corefile(node, generation)
        # Restart ONLY the dedicated isolated instance; CoreDNS reload
        # plugin is not assumed to refresh TLS files safely.
        run("restart" if current == "running" else "start", name)
        for _ in range(4):
            try:
                if status(node, run=run) != "running":
                    raise CanaryError("CoreDNS not running")
                health(host, base_ip, record["leaf_sha256"])
                health(secrets.token_hex(6) + "." + host, wildcard_ip, record["leaf_sha256"])
                if status(node, run=run) != "running":
                    raise CanaryError("CoreDNS stopped after DNS probe")
                if local.private_read(node / tls.STORE / "coredns" / "Corefile", 16384) != corefile(generation):
                    raise CanaryError("CoreDNS configuration drift after probe")
                return True
            except (OSError, ValueError, UnicodeError):
                pause(0.5)
        return False
    return reload_verify


def activate(root, spec, pin, generation, base_ip, wildcard_ip):
    # The shipped service has fixed paths. No arbitrary service root.
    if Path(root) != local.ROOT:
        raise CanaryError("Fixed Nodekit stage root required")
    node, identity = tls.approved_node(root, spec, pin)
    if not ex.hex_digest(generation):
        raise CanaryError("Reviewed certificate generation required")
    # Require explicit local, root-private authorization of the exact
    # spec, identity and expected DNS addresses before starting the canary.
    approval = local.read_json(node / "wildcard-canary-approval.json", 4096)
    expected = dict(identity, schema_version=1, canary_allowed=True,
                    base_ipv4=checked_ip(base_ip), wildcard_ipv4=checked_ip(wildcard_ip),
                    public_listener_allowed=False)
    if (approval != expected or type(approval.get("schema_version")) is not int
            or approval.get("canary_allowed") is not True
            or approval.get("public_listener_allowed") is not False):
        raise CanaryError("Explicit local canary authorization required")
    # All regional instances share the same port. Serialize across nodes,
    # not just per certificate store; never operate on another node's unit.
    with writer.locked(Path(root)) as lock:
        if lock is None:
            return {"status": "WAIT_CANARY_LOCK", "published": False}
        status(node)
        return tls.activate(root, spec, pin, generation,
                            reload_verify=callback(node, identity, base_ip, wildcard_ip))

def main():
    # Fixed local invocation, never exposed in the staging SSH protocol.
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--identity-sha", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--base-ipv4", required=True)
    parser.add_argument("--wildcard-ipv4", required=True)
    args = parser.parse_args()
    try:
        result = activate(local.ROOT, local.read_json(args.spec, 16384),
                          args.identity_sha, args.generation,
                          args.base_ipv4, args.wildcard_ipv4)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["status"] in ("TLS_SWITCH_VERIFIED", "UNCHANGED_VERIFIED") else 2
    except Exception:
        print("nodekit_wildcard_canary_blocked=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

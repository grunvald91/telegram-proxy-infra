#!/usr/bin/env python3
"""Stage the existing owned DE WEB proxy executables on FI, without activating services.
No customer secrets/configs are copied, no existing file is overwritten.
"""
import hashlib
import io
import json
import os
import pathlib
import platform
import shutil
import stat
import struct
import sys
import tempfile
import zipfile

SOURCES = {
    "tproxy-server": pathlib.Path("/usr/local/bin/tproxy-server"),
    "mtproto-proxy": pathlib.Path("/opt/MTProxy/objs/bin/mtproto-proxy"),
}
STAGE = pathlib.Path("/opt/mnebyvpn-fi-webproxy-stage")
MAX_BINARY = 64 * 1024 * 1024
MAX_BUNDLE = 2 * MAX_BINARY + 8192

def require(ok, message):
    if not ok:
        raise ValueError(message)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def elf(data):
    require(64 <= len(data) <= MAX_BINARY, "invalid executable size")
    require(data[:7] == b"\x7fELF\x02\x01\x01", "expected 64-bit little-endian ELF")
    kind, machine = struct.unpack_from("<HH", data, 16)
    require(kind in (2, 3) and machine == 62, "expected x86-64 executable")

def read_owned(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        s = os.fstat(file.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022
                and bool(s.st_mode & 0o111) and 0 < s.st_size <= MAX_BINARY, "unsafe source executable")
        data = file.read(MAX_BINARY + 1)
    require(len(data) == s.st_size, "changed executable size")
    elf(data)
    return data

def make_bundle(blobs):
    require(set(blobs) == set(SOURCES), "unexpected executable set")
    for data in blobs.values():
        elf(data)
    manifest = {name: digest(data) for name, data in blobs.items()}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
        for name, data in blobs.items():
            z.writestr(name, data)
    return out.getvalue()

def parse_bundle(raw):
    require(len(raw) <= MAX_BUNDLE, "bundle too large")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        require(len(entries) == 3 and {x.filename for x in entries} == set(SOURCES) | {"manifest.json"}, "unexpected archive entries")
        require(all(x.compress_type == zipfile.ZIP_STORED and 0 < x.file_size <= (1024 if x.filename == "manifest.json" else MAX_BINARY) for x in entries), "unsafe archive member")
        manifest = json.loads(z.read("manifest.json"))
        blobs = {name: z.read(name) for name in SOURCES}
    require(manifest == {name: digest(data) for name, data in blobs.items()}, "hash mismatch")
    for data in blobs.values():
        elf(data)
    return blobs, manifest

def secure_dir(path):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022, "unsafe staging directory")

def stage(raw):
    require(os.geteuid() == 0 and platform.machine() == "x86_64", "unsupported FI host")
    blobs, manifest = parse_bundle(raw)
    secure_dir(STAGE.parent)
    if STAGE.exists() or STAGE.is_symlink():
        secure_dir(STAGE)
        require({p.name for p in STAGE.iterdir()} == set(SOURCES) | {"manifest.json"}, "existing stage differs")
        require(all(digest(read_owned(STAGE / name)) == manifest[name] for name in SOURCES), "existing stage differs")
        p = STAGE / "manifest.json"
        s = p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022 and s.st_size <= 1024, "unsafe manifest")
        require(json.loads(p.read_text()) == manifest, "existing manifest differs")
        return "UNCHANGED"
    work = pathlib.Path(tempfile.mkdtemp(prefix=".fi-webproxy-stage-", dir=STAGE.parent))
    try:
        for name, data in blobs.items():
            p = work / name
            p.write_bytes(data)
            p.chmod(0o500)
        p = work / "manifest.json"
        p.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        p.chmod(0o400)
        # Serialize against another staging invocation. Never replace an
        # existing stage, including an empty directory.
        import fcntl
        lock = os.open(STAGE.parent / ".mnebyvpn-fi-webproxy-stage.lock",
                       os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock, "r+") as handle:
            require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode) and os.fstat(handle.fileno()).st_uid == 0, "unsafe lock")
            fcntl.flock(handle, fcntl.LOCK_EX)
            require(not STAGE.exists() and not STAGE.is_symlink(), "stage appeared concurrently")
            work.rename(STAGE)
        return "STAGED"
    finally:
        if work.exists():
            shutil.rmtree(work)

def self_test():
    sample = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HH", 3, 62) + bytes(44)
    blobs = {name: sample + name.encode() for name in SOURCES}
    decoded, manifest = parse_bundle(make_bundle(blobs))
    assert decoded == blobs and manifest == {name: digest(data) for name, data in blobs.items()}
    try:
        make_bundle({**blobs, "tproxy-server": b"invalid"})
    except ValueError:
        pass
    else:
        raise AssertionError("invalid binary accepted")
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("../not-allowed", "bad")
    try:
        parse_bundle(out.getvalue())
    except ValueError:
        pass
    else:
        raise AssertionError("unexpected member accepted")

if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--self-test"]:
            self_test()
            print("OFFLINE_STAGE_CONTRACT=PASS")
        elif sys.argv[1:] == ["--export"]:
            require(os.geteuid() == 0 and platform.machine() == "x86_64", "unsupported DE host")
            sys.stdout.buffer.write(make_bundle({name: read_owned(p) for name,p in SOURCES.items()}))
        elif sys.argv[1:] == ["--stage"]:
            result = stage(sys.stdin.buffer.read(MAX_BUNDLE + 1))
            print("FI_WEBPROXY_EXECUTABLES=" + result)
            print("FI_WEBPROXY_SERVICES_STARTED=false")
        else:
            raise ValueError("mode")
    except Exception:
        print("WEBPROXY_STAGE_ERROR", file=sys.stderr)
        sys.exit(2)

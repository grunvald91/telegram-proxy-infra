#!/usr/bin/env python3
"""Install reviewed ACME runtime as an immutable root-owned code bundle.

No credentials, unit enablement, DNS calls or legacy Certbot changes.
Run from an authenticated, root-owned reviewed source directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import sys

import acme_local_csr as local
import acme_tls_install as tls
import fleet_host_trust as trust
import nodekit

DEST = Path("/opt/mnebyvpn-nodekit/acme-runtime")
FILES = (
    "nodekit.py", "provision_node.py", "install_components.py", "tls_stage.py",
    "fleet_plan.py", "fleet_host_trust.py", "dns_plan.py", "dns_verify.py",
    "dns_writer.py", "dns_yandex.py", "dns_acme_txt.py", "acme_local_csr.py",
    "acme_exchange.py", "acme_issuance.py", "acme_staging_driver.py",
    "acme_renewal.py", "acme_tls_install.py", "acme_scheduler.py", "acme_coredns_canary.py", "acme_production.py",
)


def trusted_source(path):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("Noncanonical source")
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o022:
        raise ValueError("Unsafe source directory")


def source_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_nlink != 1 or meta.st_mode & 0o022 or not 1 <= meta.st_size <= 500000):
            raise ValueError("Unsafe runtime source")
        data = stream.read(500001)
        if len(data) != meta.st_size:
            raise ValueError("Runtime source changed")
        compile(data, path.name, "exec")
        return data


def install(source, *, dest=DEST):
    local.require_root()
    source, dest = Path(source), Path(dest)
    trusted_source(source)
    trusted_source(dest.parent.parent)
    dest.parent.mkdir(mode=0o755, exist_ok=True)
    trusted_source(dest.parent)
    bundle = {name: source_file(source / name) for name in FILES}
    manifest = {"schema_version": 1, "files": {
        name: hashlib.sha256(data).hexdigest() for name, data in bundle.items()}}
    bundle["bundle.json"] = json.dumps(manifest, sort_keys=True).encode()

    def inspect():
        local.private_dir(dest)
        if set(p.name for p in dest.iterdir()) != set(bundle):
            raise ValueError("Unexpected installed runtime files")
        for name, expected in bundle.items():
            if local.private_read(dest / name, 500000) != expected:
                raise ValueError("Runtime differs; explicit upgrade review required")
        local.fsync_dir(dest.parent)
        return {"status": "ACME_RUNTIME_INSTALLED", "files": len(FILES),
                "services_changed": False, "published": False}

    if dest.exists() or dest.is_symlink():
        return inspect()
    tmp = Path(tempfile.mkdtemp(prefix=".acme-runtime-", dir=dest.parent))
    try:
        for name, data in bundle.items():
            local.write_new(tmp / name, data)
        local.fsync_dir(tmp)
        try:
            nodekit._promote_stage_noreplace(tmp, dest)
        except FileExistsError:
            pass
        return inspect()
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--role", choices=("controller", "node"), required=True)
    parser.add_argument("--spec", type=Path)
    parser.add_argument("--identity-sha")
    args = parser.parse_args()
    try:
        if args.role == "controller":
            if args.spec is not None or args.identity_sha is not None:
                raise ValueError("Unexpected controller arguments")
            trust.check_controller()
        else:
            if args.spec is None or args.identity_sha is None:
                raise ValueError("Reviewed node spec and pin required")
            spec = nodekit.validate_spec(local.read_json(args.spec, 16384))
            tls.approved_node(local.ROOT, spec, args.identity_sha)
        print(json.dumps(install(args.source_dir), sort_keys=True))
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, SyntaxError):
        print("nodekit_acme_runtime_blocked=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

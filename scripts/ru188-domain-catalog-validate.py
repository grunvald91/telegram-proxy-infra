#!/usr/bin/env python3
"""Runner-side independent validation of the remote's strictly data-only output."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shared", HERE / "mnebydns-shared-policy-sync.py")
shared = importlib.util.module_from_spec(spec); spec.loader.exec_module(shared)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate json key")
        out[key] = value
    return out


def validate(raw):
    require(isinstance(raw, bytes) and 1 <= len(raw) <= 700000, "invalid data size")
    data = json.loads(raw, object_pairs_hook=unique)
    require(type(data) is dict and set(data) == {"schema_version", "source", "source_policy_sha256",
                "canonical_policy_sha256", "catalog_sha256", "catalog"} and
            type(data["schema_version"]) is int and data["schema_version"] == 1 and
            data["source"] == "ru188-active-personal-dns-policy", "unexpected export format")
    for name in ("source_policy_sha256", "canonical_policy_sha256", "catalog_sha256"):
        require(isinstance(data[name], str) and re.fullmatch(r"[a-f0-9]{64}", data[name]), "invalid digest")
    catalog = shared.validate_catalog(data["catalog"])
    require(set(catalog["families"]) <= set(catalog["exact"]) and
            len(set(catalog["exact"]) - set(catalog["families"])) >= 262, "partial or ambiguous roots")
    require(hashlib.sha256(shared.canonical_json(catalog)).hexdigest() == data["catalog_sha256"],
            "catalog digest mismatch")
    require(hashlib.sha256(shared.canonical_json(shared.personal_rules(catalog))).hexdigest() ==
            data["canonical_policy_sha256"], "canonical route policy digest mismatch")
    return data


def main():
    if len(sys.argv) != 3:
        return 2
    try:
        source, output = map(Path, sys.argv[1:])
        require(source.is_file() and not source.is_symlink() and 1 <= source.stat().st_size <= 700000,
                "unsafe input")
        data = validate(source.read_bytes())
        output.mkdir(mode=0o700, exist_ok=False)
        catalog = data.pop("catalog")
        (output / "catalog.json").write_bytes(shared.canonical_json(catalog))
        data.update({"exact_count": len(catalog["exact"]), "family_count": len(catalog["families"]),
                     "rule_count": len(shared.personal_rules(catalog)),
                     "source_host": "188.120.254.223", "production_write": False,
                     "github_run_id": os.environ.get("GITHUB_RUN_ID", "offline"),
                     "github_source_sha": os.environ.get("GITHUB_SHA", "offline")})
        (output / "provenance.json").write_bytes(shared.canonical_json(data))
        print(json.dumps(data, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError):
        print("RU188_CATALOG_VALIDATION_BLOCKED=true", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

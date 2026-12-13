#!/usr/bin/env python3
"""Compile one confirmed CoreDNS snapshot into regional and personal DNS policy.

No independent list. Preserve the existing strict family parser. Do not copy
temporary routes or use live subscriber state as a source of policy truth.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"nodekit"))
from fi_shared_routes import parse,hostname,covered,render_core,render_nginx

RU="188.120.254.223"
MAX_RULES=30000
# A few known-good controls protect against accidentally selecting a partial source.
CONTROLS=("chatgpt.com","auth.openai.com","www.youtube.com","a.googlevideo.com",
          "gemini.google.com","flow.google","claude.ai","x.com")
DIRECT=("example.org","api.telegram.org","t.me","dns.mnebyvpn.site")

def require(ok,reason):
    if not ok:raise ValueError(reason)

def canonical_json(obj):
    return (json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def validate_catalog(catalog):
    require(isinstance(catalog,dict) and set(catalog)=={"exact","families"},"invalid_catalog_keys")
    for kind in ("exact","families"):
        rows=catalog[kind]
        require(isinstance(rows,list) and rows==sorted(set(rows)),"invalid_catalog_order")
        require(all(hostname(x)==x for x in rows),"invalid_catalog_name")
    require(262<=len(catalog["exact"]) and 75<=len(catalog["families"]),"partial_catalog")
    require(all(covered(catalog,h) for h in CONTROLS),"missing_protected_route")
    require(not any(covered(catalog,h) for h in DIRECT),"unexpected_direct_route")
    require(len(personal_rules(catalog))<=MAX_RULES,"catalog_bound")
    return catalog

def personal_rules(catalog):
    roots=set(catalog["families"])
    return sorted(set(catalog["exact"])|roots|{"*."+r for r in roots})

def compile_snapshot(core):
    require(isinstance(core,bytes) and 0<len(core)<=2_000_000,"invalid_source_size")
    catalog=validate_catalog(parse(core.decode("utf8"),ingress=RU))
    rules=personal_rules(catalog)
    return {"schema":1,"core_sha256":sha(core),"catalog":catalog,
            "policy_sha256":sha(canonical_json(rules))}

def validate_snapshot(snapshot):
    require(isinstance(snapshot,dict) and set(snapshot)=={"schema","core_sha256","catalog","policy_sha256"},"invalid_snapshot_keys")
    require(snapshot["schema"]==1 and isinstance(snapshot["core_sha256"],str) and
            bool(re.fullmatch(r"[a-f0-9]{64}",snapshot["core_sha256"])),"invalid_snapshot_version")
    catalog=validate_catalog(snapshot["catalog"])
    require(snapshot["policy_sha256"]==sha(canonical_json(personal_rules(catalog))),"snapshot_digest_mismatch")
    return snapshot

def policy_delta(existing,snapshot):
    snapshot=validate_snapshot(snapshot)
    require(isinstance(existing,list) and 0<len(existing)<=MAX_RULES and
            all(isinstance(x,str) for x in existing),"invalid_existing_rules")
    for item in existing:
        hostname(item[2:] if item.startswith("*.") else item)
    current=set(existing); desired=set(personal_rules(snapshot["catalog"]))
    return {"added":sorted(desired-current),"removed":sorted(current-desired),"changed":current!=desired}

def snapshot_files(snapshot,out):
    snapshot=validate_snapshot(snapshot)
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/"snapshot.json").write_bytes(canonical_json(snapshot))
    (out/"policy.json").write_bytes(canonical_json(personal_rules(snapshot["catalog"])))

def main():
    if len(sys.argv)!=3:raise SystemExit("usage: mnebydns-shared-policy-sync.py Corefile new-output-directory")
    snapshot=compile_snapshot(Path(sys.argv[1]).read_bytes())
    snapshot_files(snapshot,Path(sys.argv[2]))
    print("SHARED_SOURCE_VALIDATED="+json.dumps({
        "exact":len(snapshot["catalog"]["exact"]),"families":len(snapshot["catalog"]["families"]),
        "personal_count":len(personal_rules(snapshot["catalog"])),"policy_sha256":snapshot["policy_sha256"]}),flush=True)

if __name__=="__main__":main()

#!/usr/bin/env python3
"""Build a private DNS/SNI candidate ONLY from an independently reviewed Git
catalog (normalized data, not any live Corefile). No network/host activation."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path,PurePosixPath
import re
import subprocess
import sys

from clean_stage import read_target,no_duplicates,validate_target
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"nodekit"))
import fi_shared_routes as routes

spec=importlib.util.spec_from_file_location("reviewed_shared_policy",ROOT/"scripts/mnebydns-shared-policy-sync.py")
shared=importlib.util.module_from_spec(spec);spec.loader.exec_module(shared)
FIELDS={"schema_version","node_id","stage_hostname","source_repository","source_commit","source_path",
        "catalog_sha256","approved_complete_catalog","subscriber_publication_allowed"}
REPOS={"grunvald91/telegram-proxy-infra","grunvald91/Mnebyvpn"}

class CatalogError(ValueError):pass

def require(ok,reason):
    if not ok:raise CatalogError(reason)

def read_review(path):
    require(path.is_file() and not path.is_symlink() and 1<=path.stat().st_size<=4096,"Reviewed catalog pin absent")
    return json.loads(path.read_bytes(),object_pairs_hook=no_duplicates)

def check_review(target,review):
    validate_target(target)
    require(type(review) is dict and set(review)==FIELDS and type(review["schema_version"]) is int and review["schema_version"]==1 and
            review["node_id"]==target["node_id"] and review["stage_hostname"]==target["stage_hostname"] and
            review["source_repository"] in REPOS and isinstance(review["source_commit"],str) and
            re.fullmatch(r"[0-9a-f]{40}",review["source_commit"]) and isinstance(review["catalog_sha256"],str) and
            re.fullmatch(r"[0-9a-f]{64}",review["catalog_sha256"]) and review["approved_complete_catalog"] is True and
            review["subscriber_publication_allowed"] is False,"Missing independently reviewed complete Git catalog pin")
    path=review["source_path"]
    require(isinstance(path,str) and 1<=len(path)<=200 and re.fullmatch(r"[A-Za-z0-9_./-]+\.json",path) and
            not PurePosixPath(path).is_absolute() and ".." not in PurePosixPath(path).parts and
            path.startswith("data/"),"Only normalized checked-in data/*.json catalogs accepted")

def read_catalog(target,review,checkout,*,runner=subprocess.run):
    check_review(target,review)
    def git(*args):
        return runner(["git","-C",str(checkout),*args],check=True,capture_output=True,timeout=30).stdout
    remote=git("remote","get-url","origin").decode("ascii").strip()
    require(remote in (f"https://github.com/{review['source_repository']}",f"https://github.com/{review['source_repository']}.git"),
            "Unexpected catalog repository")
    git("merge-base","--is-ancestor",review["source_commit"],"HEAD")
    raw=git("show",review["source_commit"]+":"+review["source_path"])
    require(1<=len(raw)<=700000,"Catalog size invalid")
    catalog=json.loads(raw,object_pairs_hook=no_duplicates)
    shared.validate_catalog(catalog)
    require(hashlib.sha256(shared.canonical_json(catalog)).hexdigest()==review["catalog_sha256"],
            "Canonical catalog does not match independent Git review")
    return catalog

def render(target,review,catalog):
    check_review(target,review);shared.validate_catalog(catalog)
    require(hashlib.sha256(shared.canonical_json(catalog)).hexdigest()==review["catalog_sha256"],"Catalog digest drift")
    node=target["node_id"]
    tls="/var/lib/mnebyvpn-nodekit/"+node+"/dns-candidate/tls"
    base=f"""# Replacement private DNS candidate; no public resolver.
tls://.:8853 {{
  bind 127.0.0.1
  tls {tls}/fullchain.pem {tls}/privkey.pem
  errors
  cache 20
  forward . tls://1.1.1.1 tls://1.0.0.1 {{
    tls_servername cloudflare-dns.com
    health_check 5s
  }}
}}
"""
    # Reuse the reviewed RR grammar, route chunk bounds, exact/family matching.
    # Its generation currently uses the legacy FI IP literal only in one
    # generated A answer. Bind that answer to the reviewed replacement, never
    # import the old Corefile or replace arbitrary code/config strings.
    core=routes.render_core(catalog,base)
    old='answer "{{ .Name }} 30 IN A '+routes.FI+'"'
    require(core.count(old)==1,"Unexpected legacy renderer contract")
    core=core.replace(old,'answer "{{ .Name }} 30 IN A '+target["ssh_ipv4"]+'"')
    require(routes.FI not in core and routes.DE not in core and "tls://.:18855 {" in core and "bind 127.0.0.1" in core,
            "Unexpected candidate bind or old IP")
    nginx=routes.render_nginx(catalog)
    oldpid="/run/mnebyvpn-fi-route-canary.pid"
    require(nginx.count(oldpid)==1 and nginx.count("$fi_upstream")==2,"Unexpected private SNI renderer contract")
    nginx=nginx.replace(oldpid,"/run/mnebyvpn-"+node+"-sni-canary.pid").replace("$fi_upstream","$replacement_upstream")
    require("listen 127.0.0.1:14443;" in nginx and "default \"\";" in nginx and
            "listen 0.0.0.0" not in nginx,"Candidate SNI must stay loopback and default deny")
    contents={"review.json":shared.canonical_json(review),"catalog.json":shared.canonical_json(catalog),"Corefile":core.encode("ascii"),
              "nginx.conf":nginx.encode("ascii")}
    manifest={"schema_version":1,"node_id":node,"stage_hostname":target["stage_hostname"],
              "catalog_sha256":review["catalog_sha256"],"source_repository":review["source_repository"],
              "source_commit":review["source_commit"],"source_path":review["source_path"],
              "exact_count":len(catalog["exact"]),"family_count":len(catalog["families"]),
              "files":{k:hashlib.sha256(v).hexdigest() for k,v in contents.items()},
              "private_candidate_only":True,"public_activation":False,"customer_publication":False,
              "pending":["fresh_wildcard_TLS","signed_snapshot_node_pool","controller_query_meter",
                         "private_origin_and_guarded_SNI","external_TLS_DNS_HTTPS_and_revoke"]}
    return contents|{"manifest.json":shared.canonical_json(manifest)},manifest

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("target","review","source-checkout","output"):
        p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args()
    try:
        target=read_target(a.target);review=read_review(a.review)
        catalog=read_catalog(target,review,a.source_checkout)
        files,manifest=render(target,review,catalog)
        a.output.mkdir(mode=0o700,parents=False,exist_ok=False)
        for name,body in files.items():
            path=a.output/name
            with path.open("xb") as out:out.write(body)
            path.chmod(0o600)
        print(json.dumps({"node_id":target["node_id"],"private_candidate_only":True,"exact":manifest["exact_count"],
                          "families":manifest["family_count"],"public_activation":False},sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("REPLACEMENT_DNS_CATALOG_BLOCKED=true",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

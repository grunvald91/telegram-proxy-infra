#!/usr/bin/env python3
"""Replacement private DNS entrypoint. Requires a reviewed candidate,
independent signed release, protected current snapshot, exact certificate and
private meter descriptor. Only localhost listeners; no activation or install.
"""
from __future__ import annotations
import argparse,asyncio,hashlib,json,os,re,subprocess
from pathlib import Path
from clean_stage import STATE_ROOT, no_duplicates, validate_target
from enrollment_stage import validate_trust
from fi_public_enrollment_stage import protected_dir,protected_read
from fi_dns_highwater import Highwater
from fi_dns_signed_grants import protected_file
from replacement_dns_catalog import render,shared
from replacement_dns_snapshot import PrivateDnsGate,ReplacementDnsAuthorizer,require
from replacement_dns_private_runtime import make_loopback_server,verify_certificate
from replacement_dns_meter_rpc import UnixMeterTransport,protected_openssl_meter

def read_json(path,maximum=4096):
    return json.loads(protected_file(path,max_bytes=maximum),object_pairs_hook=no_duplicates)

def context(node,*,runner=subprocess.run):
    require(node.parent==STATE_ROOT and re.fullmatch(r'rebuild-(fi|de)-[a-z0-9]{4,16}',node.name),"Wrong private DNS node")
    protected_dir(node);protected_dir(node/"dns-candidate");protected_dir(node/"dns-candidate/tls")
    target=read_json(node/"replacement-target.json");validate_target(target)
    require(target["node_id"]==node.name,"Target identity mismatch")
    trust=read_json(node/"replacement-trust.json");validate_trust(target,trust)
    work=node/"dns-candidate";controller=node/"controller-access.spki";private=node/"identity/node-private.pk8"
    node_public=protected_read(node/"identity/node-public.spki",100)
    require(hashlib.sha256(node_public).hexdigest()==trust["node_public_sha256"],"Wrong private DNS node key")
    protected_read(private,256)
    derived=runner(["/usr/bin/openssl","pkey","-inform","DER","-in",str(private),"-pubout","-outform","DER"],check=True,capture_output=True,timeout=8).stdout
    require(derived==node_public,"Private DNS node signer mismatch")
    expected=protected_file(work/"release.sha256",max_bytes=65).decode("ascii").strip()
    require(re.fullmatch(r"[a-f0-9]{64}",expected),"Private release digest absent")
    gate=PrivateDnsGate(target,trust,work/"private-release.json",controller,expected)
    require(gate(),"Private release not signed or disabled")
    review=read_json(work/"review.json")
    catalog=read_json(work/"catalog.json",700000)
    files,_manifest=render(target,review,catalog)
    for filename,raw in files.items():
        require(protected_file(work/filename,max_bytes=700000)==raw,"Private candidate file changed")
    cert=work/"tls/fullchain.pem";key=work/"tls/privkey.pem"
    certsha=hashlib.sha256(protected_file(cert,max_bytes=200000)).hexdigest()
    transport_desc=read_json(work/"meter-transport.json")
    require(transport_desc.get("nodeId")==node.name,"Private meter transport mismatches node")
    transport=UnixMeterTransport(Path("/run/mneby-replacement-dns/meter.sock"),transport_desc,gate.cache["meterTransportSha256"])
    digest=hashlib.sha256(shared.canonical_json(catalog)).hexdigest()
    require(gate.bound(digest,certsha,transport.transport_sha256),"Private DNS release differs from candidate")
    verify_certificate(target["country"].upper(),cert,key,certsha,runner=runner)
    authorizer=ReplacementDnsAuthorizer(target,trust,controller,work/"snapshot.json",Highwater(work/"snapshot-highwater.json"),gate)
    # Validate current signature, expiry/highwater before creating any listener.
    authorizer._verify(protected_file(work/"snapshot.json",max_bytes=700000))
    meter=protected_openssl_meter(transport,private,controller,trust["controller_public_sha256"],
        node_id=node.name,country=target["country"].upper(),release_sha=expected,transport_sha=transport.transport_sha256)
    return dict(authorizer=authorizer,meter=meter,cert=cert,key=key,certificate_sha=certsha,catalog=catalog,catalog_sha=digest)

async def serve(node):
    args=context(node)
    server=await make_loopback_server(**args)
    async with server:await server.serve_forever()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--node-id",required=True);p.add_argument("--check",action="store_true");a=p.parse_args()
    try:
        require(os.geteuid()==0 and re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",a.node_id),"Invalid private service identity")
        node=STATE_ROOT/a.node_id
        if a.check:context(node)
        else:asyncio.run(serve(node))
        return 0
    except Exception:
        # Never output customer labels, key contents or raw grant data.
        print("REPLACEMENT_PRIVATE_DNS_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

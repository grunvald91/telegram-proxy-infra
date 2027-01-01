#!/usr/bin/env python3
"""Country-bound, signed replacement personal DNS snapshot. Preserves existing
FI/DE bearer digests and TTL/monotonic policy, no credential issuance.
"""
import asyncio
import hashlib
import json
from pathlib import Path
import re
import threading
import time
import os
import tempfile
from clean_stage import validate_target,no_duplicates
from enrollment_stage import validate_trust
from fi_dns_signed_grants import (validate as validate_legacy,verify_signature,utc_seconds,
    protected_file,RegionalDnsGrantError,MAX_SNAPSHOT_FILE_BYTES)
from fi_dns_highwater import Highwater

ZONES={"FI":"fi.mnebyvpn.site","DE":"dns.mnebyvpn.site"}

def require(ok,reason):
    if not ok:raise RegionalDnsGrantError(reason)

def hostname_digest(country,hostname):
    require(country in ZONES and isinstance(hostname,str),"Unknown replacement DNS country")
    m=re.fullmatch(r"([a-z0-9]{12})\."+re.escape(ZONES[country]),hostname)
    require(m,"Wrong country bearer hostname")
    label=m.group(1).encode("ascii")
    return hashlib.sha256((b"MNEBYVPN_COUNTRY_DNS_V1\x00FI\x00" if country=="FI" else b"")+label).hexdigest()

def validate_snapshot(target,data,now):
    validate_target(target)
    country=target["country"].upper()
    require(type(data) is dict and data.get("nodeId")==target["node_id"] and data.get("countryCode")==country,
        "Wrong replacement snapshot node/country")
    # Reuse exact bounded schema/expiry validation without ever verifying a
    # modified transcript. Signature verification below uses the ORIGINAL.
    validate_legacy(data|{"nodeId":"fi-test-01","countryCode":"FI"},now)
    return data

def verified_snapshot(target,trust,raw,controller,now,*,verifier=verify_signature):
    validate_trust(target,trust)
    require(isinstance(raw,bytes) and 1<=len(raw)<=MAX_SNAPSHOT_FILE_BYTES,"Bad snapshot size")
    data=validate_snapshot(target,json.loads(raw,object_pairs_hook=no_duplicates),now)
    verifier(data,controller,trust["controller_public_sha256"])
    return data

def meter_policy(target,snapshot,hostname,now):
    try:
        digest=hostname_digest(target["country"].upper(),hostname)
        if not utc_seconds(snapshot["issuedAt"])-15<=now<utc_seconds(snapshot["validUntil"]):return None
        for row in snapshot["grants"]:
            if row["tokenSha256"]==digest:
                if utc_seconds(row["expiresAt"])<=now:return None
                return {"ACTIVE":"LEGACY","ACTIVE_TRIAL":"TRIAL"}.get(row["state"])
    except (KeyError,TypeError,ValueError):pass
    return None

def atomic_snapshot(path,raw):
    root=path.parent
    require(not root.is_symlink() and root.is_dir() and root.stat().st_uid==0 and not root.stat().st_mode&0o077,
        "Unsafe replacement snapshot directory")
    if path.exists() or path.is_symlink():protected_file(path,max_bytes=MAX_SNAPSHOT_FILE_BYTES)
    fd,tmp=tempfile.mkstemp(prefix=".replacement-dns-",dir=root)
    try:
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        dfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:Path(tmp).unlink(missing_ok=True)

class ReplacementDnsAuthorizer:
    def __init__(self,target,trust,controller,path,highwater,gate,*,clock=time.time,reader=protected_file,verifier=verify_signature):
        validate_trust(target,trust)
        require(callable(gate),"Separate signed private DNS gate required")
        self.target,self.trust,self.controller,self.path=target,trust,controller,path
        self.fence,self.gate,self.clock,self.reader,self.verifier=highwater,gate,clock,reader,verifier
        self.lock=threading.Lock();self.cache=None;self.cache_until=0
    def digest(self,host):return hostname_digest(self.target["country"].upper(),host)
    def _verify(self,raw):
        data=verified_snapshot(self.target,self.trust,raw,self.controller,self.clock(),verifier=self.verifier)
        self.fence.observe(data)
        return data
    def accept(self,raw):
        with self.lock:
            require(self.gate() is True,"Private DNS gate off")
            data=self._verify(raw)
            atomic_snapshot(self.path,raw)
            self.cache=None
            return data["revision"]
    def _check(self,host):
        with self.lock:
            try:
                self.digest(host)
                if self.gate() is not True:return None
                now=self.clock()
                if self.cache is None or self.cache_until<=now:
                    self.cache=self._verify(self.reader(self.path,max_bytes=MAX_SNAPSHOT_FILE_BYTES))
                    self.cache_until=now+1
                return meter_policy(self.target,self.cache,host,now) if self.gate() is True else None
            except (OSError,ValueError,TypeError,KeyError):return None
    async def meter_policy(self,host):return await asyncio.to_thread(self._check,host)
    async def allowed(self,host):return await self.meter_policy(host) in ("LEGACY","TRIAL")

RELEASE_FIELDS={"schemaVersion","nodeId","countryCode","zone","nodePublicSha256","controllerPublicSha256",
 "catalogSha256","certificateSha256","meterTransportSha256","reviewRevision","privateRuntimeApproved",
 "publicActivation","signature"}
def release_message(r):
    require(type(r) is dict and set(r)==RELEASE_FIELDS and r["schemaVersion"]==1 and r["countryCode"] in ZONES and
        r["zone"]==ZONES[r["countryCode"]] and isinstance(r["nodeId"],str) and
        re.fullmatch(r"rebuild-(fi|de)-[a-z0-9]{4,16}",r["nodeId"]) and r["nodeId"].split("-")[1].upper()==r["countryCode"] and
        type(r["reviewRevision"]) is int and 1<=r["reviewRevision"]<=1000000000 and
        r["privateRuntimeApproved"] is True and r["publicActivation"] is False,"Invalid private DNS release")
    hashes=[r[k] for k in ("nodePublicSha256","controllerPublicSha256","catalogSha256","certificateSha256","meterTransportSha256")]
    require(all(isinstance(h,str) and re.fullmatch(r"[a-f0-9]{64}",h) for h in hashes) and hashes[0]!=hashes[1],"Invalid DNS release hashes")
    return json.dumps(["MNEBYVPN_REPLACEMENT_DNS_PRIVATE_RUNTIME_V1",1,r["nodeId"],r["countryCode"],r["zone"],
        *hashes,r["reviewRevision"],True,False],separators=(",",":"),ensure_ascii=True).encode("ascii")

def verify_release(target,trust,r,controller,expected_sha,*,runner=None):
    import base64,subprocess
    validate_trust(target,trust)
    body=release_message(r)
    require(hashlib.sha256(body).hexdigest()==expected_sha and r["nodeId"]==target["node_id"] and
        r["nodePublicSha256"]==trust["node_public_sha256"] and r["controllerPublicSha256"]==trust["controller_public_sha256"],
        "DNS release differs from reviewed target")
    public=protected_file(controller,max_bytes=100)
    require(hashlib.sha256(public).hexdigest()==trust["controller_public_sha256"] and public.startswith(bytes.fromhex("302a300506032b6570032100")) and len(public)==44,
        "Wrong DNS controller pin")
    require(isinstance(r["signature"],str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",r["signature"]),"Missing release signature")
    sig=base64.urlsafe_b64decode(r["signature"]+"==")
    require(len(sig)==64 and base64.urlsafe_b64encode(sig).decode().rstrip("=")==r["signature"],"Noncanonical release signature")
    with tempfile.TemporaryDirectory(prefix="replacement-dns-release-") as d:
        p=Path(d);(p/"msg").write_bytes(body);(p/"sig").write_bytes(sig)
        (runner or subprocess.run)(["openssl","pkeyutl","-verify","-pubin","-inkey",str(controller),"-keyform","DER",
          "-rawin","-in",str(p/"msg"),"-sigfile",str(p/"sig")],check=True,capture_output=True,timeout=5)
    return r

class PrivateDnsGate:
    """Durable, independently reviewed private release; deny when missing or
    locally disabled. No path to public listener or subscriber issuance."""
    def __init__(self,target,trust,release_path,controller,expected_sha,*,clock=time.time):
        validate_trust(target,trust)
        self.target,self.trust,self.path,self.controller,self.expected_sha=target,trust,release_path,controller,expected_sha
        self.clock=clock;self.cache=None;self.until=0
    def __call__(self):
        try:
            if (self.path.parent/"private-dns-disabled").exists() or (self.path.parent/"private-dns-disabled").is_symlink():return False
            current=self.clock()
            if self.cache is None or current>=self.until:
                raw=protected_file(self.path,max_bytes=4096)
                self.cache=verify_release(self.target,self.trust,json.loads(raw,object_pairs_hook=no_duplicates),self.controller,self.expected_sha)
                self.until=current+1
            return True
        except Exception:
            self.cache=None;return False
    def bound(self,catalog_sha,certificate_sha,meter_sha):
        return self() and self.cache["catalogSha256"]==catalog_sha and self.cache["certificateSha256"]==certificate_sha and self.cache["meterTransportSha256"]==meter_sha

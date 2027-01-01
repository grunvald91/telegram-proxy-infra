"""Per-user replacement DoT: true TLS SNI + signed snapshot + shared meter.
Only loopback; public ingress remains a separate reviewed gate.
"""
import asyncio
from collections import Counter
import hashlib
from pathlib import Path
import ssl
import subprocess
import weakref
from fi_dns_metered_dot import serve_one_tls_stream,LoopbackTlsResolver
from fi_dns_customer_policy import chargeable_questions
from replacement_dns_snapshot import ReplacementDnsAuthorizer,PrivateDnsGate,ZONES,require
from replacement_dns_catalog import shared
from fi_dns_signed_grants import protected_file

def verify_certificate(country,cert,key,expected_sha,*,runner=subprocess.run):
    require(country in ZONES,"Unknown certificate country")
    raw=protected_file(cert,max_bytes=200000)
    protected_file(key,max_bytes=200000)
    require(hashlib.sha256(raw).hexdigest()==expected_sha,"Unreviewed wildcard certificate")
    result=runner(["openssl","x509","-in",str(cert),"-noout","-ext","subjectAltName"],check=True,capture_output=True,text=True,timeout=5)
    names=[x.strip() for line in result.stdout.splitlines()[1:] for x in line.split(",")]
    require("DNS:*."+ZONES[country] in names,"Missing existing country wildcard")
    runner(["openssl","x509","-in",str(cert),"-noout","-checkend","86400"],check=True,capture_output=True,timeout=5)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert),str(key))
    return context

class Bindings:
    def __init__(self,context,authorizer):
        self.context=context;self.authorizer=authorizer;self.names=weakref.WeakKeyDictionary()
        self.context.set_servername_callback(self.on_sni)
    def on_sni(self,obj,name,_context):
        try:self.authorizer.digest(name);self.names[obj]=name;return None
        except (TypeError,ValueError):return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
    def name(self,writer):return self.names.get(writer.get_extra_info("ssl_object"))

async def make_loopback_server(*,authorizer,meter,cert,key,certificate_sha,catalog,catalog_sha,port=18854,origin_port=18855):
    require(isinstance(authorizer,ReplacementDnsAuthorizer) and meter is not None and
        all(callable(getattr(meter,k,None)) for k in ("reserve","settle","release")),"Signed authorizer and transactional meter required")
    require(port==0 or type(port) is int and 1024<=port<=65535,"Invalid private listener")
    shared.validate_catalog(catalog)
    require(hashlib.sha256(shared.canonical_json(catalog)).hexdigest()==catalog_sha,"Unreviewed route catalog")
    country=authorizer.target["country"].upper()
    require(isinstance(authorizer.gate,PrivateDnsGate) and authorizer.gate.bound(catalog_sha,certificate_sha,
        getattr(meter,"transport_sha256",None)),"Private DNS release/catalog/certificate/meter binding absent")
    context=verify_certificate(country,cert,key,certificate_sha)
    bind=Bindings(context,authorizer)
    resolver=LoopbackTlsResolver("aaaaaaaaaaaa."+ZONES[country],origin_port,hostname_digest_fn=authorizer.digest)
    chargeable=chargeable_questions(catalog)
    total=0;per=Counter()
    async def handle(reader,writer):
        nonlocal total
        total+=1;digest=None;counted=False
        try:
            name=bind.name(writer)
            if name is None or total>48:return
            digest=authorizer.digest(name)
            if per[digest]>=4:return
            per[digest]+=1;counted=True
            await serve_one_tls_stream(reader,writer,name,authorizer=authorizer,meter=meter,resolver=resolver,
                chargeable=chargeable,meter_policy=authorizer.meter_policy,hostname_digest_fn=authorizer.digest)
        finally:
            if counted:
                per[digest]-=1
                if per[digest]==0:del per[digest]
            total-=1
            if not writer.is_closing():
                writer.close()
                try:await asyncio.wait_for(writer.wait_closed(),timeout=2)
                except (OSError,asyncio.TimeoutError,ssl.SSLError):pass
    return await asyncio.start_server(handle,host="127.0.0.1",port=port,ssl=context,ssl_handshake_timeout=5,backlog=48)

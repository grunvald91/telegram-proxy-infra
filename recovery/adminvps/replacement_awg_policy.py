#!/usr/bin/env python3
"""Pure signed runtime-admission contract for new replacement node identities.

This module does not start a service, alter inventory, or issue customer grants.
A replacement uses its own signature domain; FI217 approvals cannot be reused.
"""
from __future__ import annotations
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile

from fi_awg_production_policy import canonical_key, BINARIES, SHA, SIGNATURE, SPKI_HEADER

NODE = re.compile(r"rebuild-(fi|de)-[a-z0-9]{4,16}\Z")
FIELDS = {"schemaVersion", "nodeId", "endpointHost", "nodePublicSha256",
          "controllerPublicSha256", "configSha256", "serverPublicKeySha256",
          "sourceBinarySha256", "awgPool", "egressInterface", "approvalRevision",
          "signature"}

class ReplacementAdmissionError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise ReplacementAdmissionError(message)

def pool(value):
    require(isinstance(value, str), "Missing replacement pool")
    try:
        net=ipaddress.IPv4Network(value, strict=True)
    except ValueError as exc:
        raise ReplacementAdmissionError("Invalid replacement pool") from exc
    require(str(net)==value and net.prefixlen==24 and net.subnet_of(ipaddress.IPv4Network("10.73.0.0/16")) and not net.overlaps(ipaddress.IPv4Network("10.73.91.0/24")), "Invalid or overlapping legacy pool")
    return net

def message(approval):
    require(type(approval) is dict and set(approval)==FIELDS, "Unexpected approval schema")
    node=approval["nodeId"]
    require(isinstance(node,str) and NODE.fullmatch(node) and approval["endpointHost"]==node+".mnebyvpn.site",
            "Only distinct replacement endpoint allowed")
    require(type(approval["schemaVersion"]) is int and approval["schemaVersion"]==1 and type(approval["approvalRevision"]) is int and 1<=approval["approvalRevision"]<=1_000_000_000, "Invalid approval revision")
    for k in ("nodePublicSha256","controllerPublicSha256","configSha256","serverPublicKeySha256"):
        require(isinstance(approval[k],str) and SHA.fullmatch(approval[k]), "Missing identity hash")
    require(approval["nodePublicSha256"]!=approval["controllerPublicSha256"], "Distinct key identities required")
    hashes=approval["sourceBinarySha256"]
    require(type(hashes) is dict and set(hashes)==BINARIES and all(isinstance(v,str) and SHA.fullmatch(v) for v in hashes.values()), "Incomplete binary identity")
    pool(approval["awgPool"])
    iface=approval["egressInterface"]
    require(isinstance(iface,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}",iface) and iface not in {"lo","awg0"}, "Invalid egress interface")
    require(isinstance(approval["signature"],str) and SIGNATURE.fullmatch(approval["signature"]), "Missing runtime signature")
    return json.dumps(["MNEBYVPN_REPLACEMENT_AWG_RUNTIME_V1", 1, node, approval["endpointHost"],
                       approval["nodePublicSha256"], approval["controllerPublicSha256"],
                       approval["configSha256"], approval["serverPublicKeySha256"],
                       [hashes[k] for k in sorted(BINARIES)], approval["awgPool"], iface,
                       approval["approvalRevision"]], separators=(",",":"), ensure_ascii=True).encode("ascii")

def material_message(material):
    require(type(material) is dict and set(material)==FIELDS-{"approvalRevision","signature"},
            "Unexpected material fields")
    return message(material|{"approvalRevision":1,"signature":"A"*86})


def material_digest(material):
    return hashlib.sha256(material_message(material)).hexdigest()


def attestation_message(material):
    return json.dumps(["MNEBYVPN_REPLACEMENT_AWG_MATERIAL_V1",material_digest(material)],
                      separators=(",",":"),ensure_ascii=True).encode("ascii")

def verify(approval, node_public, controller_public, *, runner=subprocess.run):
    raw=message(approval)
    for key,value in (("nodePublicSha256",node_public),("controllerPublicSha256",controller_public)):
        require(isinstance(value,bytes) and len(value)==44 and value.startswith(SPKI_HEADER) and hashlib.sha256(value).hexdigest()==approval[key], "Pinned SPKI mismatch")
    sig=base64.urlsafe_b64decode(approval["signature"]+"==")
    require(len(sig)==64 and base64.urlsafe_b64encode(sig).decode().rstrip("=")==approval["signature"], "Noncanonical signature")
    with tempfile.TemporaryDirectory(prefix="replacement-awg-admission-") as path:
        root=Path(path)
        (root/"key").write_bytes(controller_public); (root/"msg").write_bytes(raw); (root/"sig").write_bytes(sig)
        try:
            result=runner(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-inkey",str(root/"key"),"-keyform","DER","-rawin","-in",str(root/"msg"),"-sigfile",str(root/"sig")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8,check=False)
        except (OSError,subprocess.SubprocessError) as exc:
            raise ReplacementAdmissionError("Runtime signature verification unavailable") from exc
        require(result.returncode==0,"Runtime signature invalid")

def material(target, trust, manifest, awg, conf, node_public, controller_public, *, egress_interface):
    """Compute approval material only from reviewed inventory and attested local state."""
    from clean_stage import validate_target
    from enrollment_stage import validate_trust
    validate_target(target); validate_trust(target, trust)
    node=target["node_id"]
    require(manifest.get("node_id")==node and manifest.get("advertise_host")==target["stage_hostname"] and awg.get("node_id")==node,"Wrong node manifest")
    staged=(manifest.get("state")=="testing" and manifest.get("registration_enabled") is False and manifest.get("activation_enabled") is False and awg.get("state")=="staged" and awg.get("activation_enabled") is False and awg.get("peers_enabled") is False)
    active=(manifest.get("state")=="active" and manifest.get("registration_enabled") is True and manifest.get("activation_enabled") is True and awg.get("state")=="active" and awg.get("activation_enabled") is True and awg.get("peers_enabled") is True)
    require(staged or active, "Unexpected node lifecycle state")
    require(awg.get("protocol")=="AmneziaWG 3.1" and awg.get("port")==51821, "Unexpected AWG protocol or port")
    digest=lambda value: hashlib.sha256(value).hexdigest()
    require(digest(node_public)==trust["node_public_sha256"] and digest(controller_public)==trust["controller_public_sha256"],"Wrong node/controller SPKI")
    address=str(pool(target["awg_pool"]).network_address+1)+"/24"
    require(awg.get("test_address")==address and [line for line in conf.decode("ascii").splitlines() if line.startswith("Address =")]==["Address = "+address], "AWG pool drift")
    require(digest(conf)==awg.get("config_sha256") and "[Peer]" not in conf.decode("ascii") and awg.get("subscribers_enabled") is False, "AWG config drift or subscribers enabled")
    return {"schemaVersion":1,"nodeId":node,"endpointHost":target["stage_hostname"],"nodePublicSha256":digest(node_public),"controllerPublicSha256":digest(controller_public),"configSha256":digest(conf),"serverPublicKeySha256":digest(canonical_key(awg.get("server_public_key"))),"sourceBinarySha256":awg["source_binary_sha256"],"awgPool":target["awg_pool"],"egressInterface":egress_interface}

def admit(approval, target, trust, manifest, awg, conf, node_public, controller_public, *, egress_interface):
    expected=material(target,trust,manifest,awg,conf,node_public,controller_public,egress_interface=egress_interface)
    verify(approval,node_public,controller_public)
    require(all(approval[key]==value for key,value in expected.items()), "Signed runtime identity differs from staged identity")
    return {"node_id":target["node_id"],"production_approval":"signed","customer_release":False}

"""Replacement query meter adapter for signed controller decisions (private transport injected).

No network listener, SSH command, key discovery or service installation.
The transport must be independently authenticated/confidential and bounded.
The current OpenSSL helpers are a correctness baseline, not a load-tested
production signer; no customer traffic is enabled by importing this module.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import secrets
import tempfile
import time
from typing import Awaitable, Callable
import uuid

from fi_enrollment_ssh import private_file, openssl_sign, openssl_verify

MAX_WIRE = 4096
HEX = re.compile(r"[a-f0-9]{64}\Z")
SIG = re.compile(r"[A-Za-z0-9_-]{86}\Z")
UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\Z")
DENIALS = {"DENY_INVALID", "DENY_NODE", "DENY_REPLAY", "DENY_DISABLED",
           "DENY_UNKNOWN", "DENY_DUPLICATE", "DENY_INACTIVE", "DENY_QUOTA"}


class MeterRpcError(ValueError):
    pass


def canonical(values: list) -> bytes:
    return json.dumps(values, separators=(",", ":"), ensure_ascii=False).encode("utf8")


def request_bytes(request: dict) -> bytes:
    return canonical(["MNEBYVPN_REPLACEMENT_DNS_METER_REQUEST_V1", request["version"],
                      request["nodeId"], request["countryCode"], request["releaseSha256"], request["op"],
                      request["requestId"], request["tokenSha256"],
                      request["issuedAt"], request["nonce"]])


def decision_bytes(decision: dict) -> bytes:
    return canonical(["MNEBYVPN_REPLACEMENT_DNS_METER_DECISION_V1", decision["version"],
                      decision["requestSha256"], decision["result"],
                      decision["decidedAt"]])


def timestamp(now: float) -> str:
    return dt.datetime.fromtimestamp(now, dt.timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def unique_object(pairs: list) -> dict:
    out = {}
    for key, value in pairs:
        if key in out:
            raise MeterRpcError("Duplicate meter response field")
        out[key] = value
    return out


def validate_decision(raw: bytes, request: dict, now: float) -> tuple[dict, bytes]:
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_WIRE:
        raise MeterRpcError("Invalid meter response size")
    obj = json.loads(raw.decode("utf8"), object_pairs_hook=unique_object)
    if (not isinstance(obj, dict) or set(obj) != {
        "version", "requestSha256", "result", "decidedAt", "signature"}
        or type(obj["version"]) is not int or obj["version"] != 1
        or obj["requestSha256"] != hashlib.sha256(request_bytes(request)).hexdigest()
        or not isinstance(obj["decidedAt"], str)
        or not UTC.fullmatch(obj["decidedAt"])
        or not isinstance(obj["signature"], str)
        or not SIG.fullmatch(obj["signature"])):
        raise MeterRpcError("Unbound meter response")
    decided = dt.datetime.fromisoformat(obj["decidedAt"].replace("Z", "+00:00")).timestamp()
    issued = dt.datetime.fromisoformat(request["issuedAt"].replace("Z", "+00:00")).timestamp()
    if (timestamp(decided) != obj["decidedAt"] or abs(now - decided) > 15
            or abs(now - issued) > 15):
        raise MeterRpcError("Stale meter response")
    result = obj["result"]
    allowed = {"RESERVED"} if request["op"] == "reserve" else {"SETTLED", "RELEASED"}
    if not isinstance(result, str) or result not in allowed | DENIALS:
        raise MeterRpcError("Unexpected meter result")
    signature = base64.urlsafe_b64decode(obj["signature"] + "==")
    if len(signature) != 64 or base64.urlsafe_b64encode(signature).rstrip(b"=").decode() != obj["signature"]:
        raise MeterRpcError("Noncanonical meter signature")
    return obj, signature


class ReplacementSignedQueryMeter:
    """Implements the metered DoT QueryMeter interface, never trusts plain booleans."""

    def __init__(self, transport: Callable[[bytes], Awaitable[bytes]],
                 node_sign: Callable[[bytes], bytes],
                 controller_verify: Callable[[bytes, bytes], None],
                 *, node_id: str, country: str, release_sha: str, transport_sha: str, clock: Callable[[], float] = time.time):
        if not all(callable(x) for x in (transport, node_sign, controller_verify, clock)):
            raise MeterRpcError("Missing required private meter dependencies")
        if not isinstance(node_id,str) or not re.fullmatch(r'rebuild-(fi|de)-[a-z0-9]{4,16}',node_id) or country != node_id.split('-')[1].upper() or not isinstance(release_sha,str) or not HEX.fullmatch(release_sha) or not isinstance(transport_sha,str) or not HEX.fullmatch(transport_sha):
            raise MeterRpcError('Invalid replacement meter identity')
        self.node_id,self.country,self.release_sha,self.transport_sha256=node_id,country,release_sha,transport_sha
        self.transport, self.node_sign = transport, node_sign
        self.controller_verify, self.clock = controller_verify, clock

    async def _apply(self, op: str, request_id: uuid.UUID, digest: str | None = None) -> str:
        if not isinstance(request_id, uuid.UUID) or request_id.version != 4:
            raise MeterRpcError("Invalid meter request ID")
        if op == "reserve" and (not isinstance(digest, str) or not HEX.fullmatch(digest)):
            raise MeterRpcError("Invalid meter credential digest")
        request = {"version": 1, "nodeId": self.node_id, "countryCode": self.country, "releaseSha256": self.release_sha,
                   "op": op, "requestId": str(request_id), "tokenSha256": digest,
                   "issuedAt": timestamp(self.clock()), "nonce": secrets.token_hex(32)}
        signature = await asyncio.to_thread(self.node_sign, request_bytes(request))
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise MeterRpcError("Invalid node signer result")
        raw = await self.transport(json.dumps({**request, "signature":
            base64.urlsafe_b64encode(signature).rstrip(b"=").decode()},
            separators=(",", ":")).encode())
        decision, proof = validate_decision(raw, request, self.clock())
        verified = await asyncio.to_thread(self.controller_verify, decision_bytes(decision), proof)
        if verified is not None:
            raise MeterRpcError("Invalid verifier contract")
        # Check again after the potentially slow verification.
        validate_decision(raw, request, self.clock())
        return decision["result"]

    async def reserve(self, token_sha256: str, request_id: uuid.UUID) -> bool:
        return await self._apply("reserve", request_id, token_sha256) == "RESERVED"

    async def settle(self, request_id: uuid.UUID) -> bool:
        return await self._apply("settle", request_id) == "SETTLED"

    async def release(self, request_id: uuid.UUID) -> None:
        if await self._apply("release", request_id) not in ("RELEASED", "SETTLED"):
            raise MeterRpcError("Meter cleanup not confirmed")


def protected_openssl_meter(transport: Callable[[bytes], Awaitable[bytes]],
                           node_private_der: Path, controller_public_der: Path,
                           controller_pin: str, *, node_id: str, country: str, release_sha: str, transport_sha: str) -> ReplacementSignedQueryMeter:
    """Root-only existing enrollment keys; independent controller SPKI pin."""
    private_file(node_private_der)
    def verify_controller(message: bytes, signature: bytes) -> None:
        raw = private_file(controller_public_der, 100)
        if (not isinstance(controller_pin, str) or not HEX.fullmatch(controller_pin)
            or len(raw) != 44 or not raw.startswith(bytes.fromhex("302a300506032b6570032100"))
            or hashlib.sha256(raw).hexdigest() != controller_pin):
            raise MeterRpcError("Untrusted meter controller key")
        # Verify the exact bytes that were pinned, not a reopened source path.
        with tempfile.TemporaryDirectory(prefix="replacement-meter-pinned-") as tmp:
            pinned = Path(tmp) / "controller.der"
            pinned.write_bytes(raw)
            pinned.chmod(0o600)
            openssl_verify(pinned, signature, message)
    def sign_node(message: bytes) -> bytes:
        private_file(node_private_der)
        return openssl_sign(node_private_der, message)
    return ReplacementSignedQueryMeter(transport, sign_node, verify_controller,node_id=node_id,country=country,release_sha=release_sha,transport_sha=transport_sha)

class UnixMeterTransport:
    """Bounded line protocol to a local, independently established private SSH
    tunnel. No remote network connection setup or implicit host trust.
    Directory and socket must be owned by the service account (root for
    staging); no other account may replace the socket or connect to it.
    """
    def __init__(self,path: Path, descriptor: dict, expected_sha: str):
        import stat
        if type(descriptor) is not dict or set(descriptor)!={'version','nodeId','controllerHost','controllerSshHostKeySha256','socketPath'} or descriptor['version']!=1:
            raise MeterRpcError('Invalid meter transport review')
        path=Path(path)
        if (not path.is_absolute() or str(path)!=descriptor['socketPath'] or path.parent!=Path('/run/mneby-replacement-dns') or path.name!='meter.sock'
            or not isinstance(descriptor['nodeId'],str) or not re.fullmatch(r'rebuild-(fi|de)-[a-z0-9]{4,16}',descriptor['nodeId'])
            or not isinstance(descriptor['controllerHost'],str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,250}',descriptor['controllerHost'])
            or not isinstance(descriptor['controllerSshHostKeySha256'],str) or not HEX.fullmatch(descriptor['controllerSshHostKeySha256'])):
            raise MeterRpcError('Invalid private transport descriptor')
        self.transport_sha256=hashlib.sha256(canonical(['MNEBYVPN_REPLACEMENT_DNS_METER_TRANSPORT_V1',1,descriptor['nodeId'],descriptor['controllerHost'],descriptor['controllerSshHostKeySha256'],str(path)])).hexdigest()
        if self.transport_sha256!=expected_sha:raise MeterRpcError('Unreviewed private transport')
        self.path=path
    async def __call__(self,raw: bytes)->bytes:
        import os,stat
        if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_WIRE or b'\n' in raw:raise MeterRpcError('Invalid meter frame')
        parent=self.path.parent.lstat();sock=self.path.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or parent.st_mode&0o077 or not stat.S_ISSOCK(sock.st_mode) or sock.st_uid!=os.geteuid() or sock.st_mode&0o077:
            raise MeterRpcError('Unprotected private meter endpoint')
        async def exchange():
            reader,writer=await asyncio.open_unix_connection(str(self.path),limit=MAX_WIRE+1)
            try:
                writer.write(raw+b'\n')
                await writer.drain()
                data=await reader.readline()
                if not data.endswith(b'\n') or not 1<=len(data)-1<=MAX_WIRE:raise MeterRpcError('Invalid meter reply frame')
                return data[:-1]
            finally:
                writer.close()
                await writer.wait_closed()
        return await asyncio.wait_for(exchange(),timeout=4)

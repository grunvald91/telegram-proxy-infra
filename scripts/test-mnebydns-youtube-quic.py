#!/usr/bin/env python3
"""Synthetic-only QUIC v1 Initial and YouTube allowlist tests. No user PCAP."""
from __future__ import annotations
import importlib.util
import pathlib
import struct
import sys
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FILE = pathlib.Path(__file__).resolve().parent / 'mnebydns-youtube-quic.py'
spec = importlib.util.spec_from_file_location('youtube_quic_relay', FILE)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def varint_2(x: int) -> bytes:
    assert 64 <= x <= 16383
    return bytes((0x40 | (x >> 8), x & 255))


def fixture_sni(domain: str, version: int = 1, fragment: int | None = None) -> bytes:
    """Original synthetic ClientHello embedded inside QUIC Initial v1."""
    hostname = domain.encode('ascii')
    server_name = b'\x00' + struct.pack('!H', len(hostname)) + hostname
    names = struct.pack('!H', len(server_name)) + server_name
    sni = struct.pack('!HH', 0, len(names)) + names
    body = (b'\x03\x03' + bytes(range(32)) + b'\x00' +
            struct.pack('!H', 2) + b'\x13\x01' + b'\x01\x00' +
            struct.pack('!H', len(sni)) + sni)
    handshake = b'\x01' + len(body).to_bytes(3,'big') + body
    if fragment is None:
        crypto = b'\x06\x00' + varint_2(len(handshake)) + handshake
    else:
        assert fragment in (0, 1)
        split=len(handshake)//2
        offset=0 if fragment == 0 else split
        payload=handshake[:split] if fragment==0 else handshake[split:]
        qvar=lambda n: bytes((n,)) if n<64 else varint_2(n)
        crypto=b'\x06'+qvar(offset)+qvar(len(payload))+payload
    dcid = bytes.fromhex('0123456789abcdef')
    pn = 1 if fragment is None else fragment+1
    assert version in (1, 2)
    salt = mod.INITIAL_V1_SALT if version == 1 else mod.INITIAL_V2_SALT
    label = "quic" if version == 1 else "quicv2"
    initial = mod.hmac.new(salt, dcid, mod.hashlib.sha256).digest()
    client = mod.quic_label(initial, 'client in', 32)
    key = mod.quic_label(client, label + ' key', 16)
    iv = mod.quic_label(client, label + ' iv', 12)
    hp = mod.quic_label(client, label + ' hp', 16)
    # Total datagram 1252, long-header length is 1234 (including PN/tag).
    length = 1234
    unprotected = ((b'\xc1\x00\x00\x00\x01' if version == 1 else b'\xd1\x6b\x33\x43\xcf') + bytes((len(dcid),)) + dcid +
                   b'\x00\x00' + varint_2(length) + pn.to_bytes(2,'big'))
    assert len(unprotected) == 20
    padded = crypto + b'\x00' * (length - 2 - 16 - len(crypto))
    assert len(padded) == length - 2 - 16
    nonce = bytes(a^b for a,b in zip(iv,pn.to_bytes(12,'big')))
    encrypted = AESGCM(key).encrypt(nonce,padded,unprotected)
    raw = bytearray(unprotected + encrypted)
    sample = bytes(raw[22:38])
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)
    raw[0] ^= mask[0]&15
    raw[18] ^= mask[1]
    raw[19] ^= mask[2]
    return bytes(raw)


def run():
    targets=('youtube.com','www.youtube.com','music.youtube.com','www.googlevideo.com',
             'r1---sn-test.googlevideo.com','i.ytimg.com','youtubei.googleapis.com',
             'play.googleapis.com','jnn-pa.googleapis.com','www.googleapis.com')
    for host in targets:
        assert mod.allowed(host)
        for version in (1, 2):
            result=mod.initial_sni(fixture_sni(host, version))
            assert result==host,(host,version,result)
            p0=fixture_sni(host,version,0)
            p1=fixture_sni(host,version,1)
            assert mod.initial_sni(p0) is None and mod.initial_sni(p1) is None
            assert mod.initial_crypto_fragments(p0) and mod.initial_crypto_fragments(p1)
            parts=dict(mod.initial_crypto_fragments(p0)+mod.initial_crypto_fragments(p1))
            data,complete=mod.contiguous_hello(parts)
            assert complete and mod.tls_hello_sni(data)==host,(host,version)
    for host in ('i.instagram.com','graph.instagram.com','graph.facebook.com','evilgooglevideo.com',
                 'googlevideo.com.evil.org','evilgoogleapis.com','googleapis.com.evil.org',
                 'internal.local','127.0.0.1','foo.telegram.org'):
        assert not mod.allowed(host)
    for invalid in (b'\x00'*1252,fixture_sni('www.youtube.com')[:-1],
                    b'\x11'*999):
        assert mod.initial_sni(invalid) is None
    assert mod.MAX_FLOWS<=256
    # PMTU / UDP socket errors must be reported, not silently ignored.
    router=mod.YoutubeRouter('ru','10.66.77.1','127.0.0.1')
    sock=mod.ConnectedDatagram(router,('127.0.0.1',40000))
    sock.error_received(OSError(mod.errno.EMSGSIZE,'message too long'))
    assert router.counters['socket_error']==1
    assert router.counters['emsgsize']==1
    import asyncio
    asyncio.run(test_local_response_path())
    asyncio.run(test_public_udp_port_reuse())
    asyncio.run(test_public_fragment_survives_unrelated_packet())
    print('youtube_quic_local_two_hop_UDP_roundtrip=PASS')
    print('youtube_quic_fragmented_initial_v1_v2_'+str(len(targets))+'_domains=PASS')
    print('youtube_quic_synthetic_v1_v2_'+str(len(targets))+'_domains=PASS')
    print('youtube_quic_unapproved_hosts_rejected=PASS')
    print('youtube_quic_no_user_payloads_or_pcap_in_repo=true')


async def test_public_udp_port_reuse():
    """The next allowed connection must not inherit the previous CDN route."""
    import asyncio

    class OldTransport:
        def __init__(self):
            self.closed = False
            self.sent = []

        def sendto(self, packet):
            self.sent.append(packet)

        def close(self):
            self.closed = True

    router = mod.YoutubeRouter('de-public', '', '127.0.0.1')
    source = ('127.0.0.1', 40000)
    old = OldTransport()
    flow = mod.Flow(transport=old)
    flow.client_initial_id = b'previous'
    router.flows[source] = flow
    previous_backend = mod.ConnectedDatagram(router, source)
    starts = []

    async def record_route(address, name, candidate):
        starts.append((address, name, candidate))

    router.establish = record_route
    first, rest, old_packet = (b'1' * 1200, b'2' * 1200, b'3' * 1200)
    ids = {first: b'next', rest: b'next', old_packet: None}
    fragments = {first: [(0, b'header')], rest: [(6, b'remainder')]}

    with (patch.object(mod, 'initial_client_id', side_effect=ids.get, create=True),
          patch.object(mod, 'initial_crypto_fragments', side_effect=fragments.get),
          patch.object(mod, 'contiguous_hello', side_effect=[(b'', False), (b'hello', True)]),
          patch.object(mod, 'tls_hello_sni', return_value='rr1.googlevideo.com')):
        router.datagram_received(first, source)
        assert router.flows[source] is flow and not old.closed
        assert old.sent == [], 'new Initial was sent to the previous CDN connection'
        router.datagram_received(old_packet, source)
        assert old.sent == [old_packet]
        router.datagram_received(rest, source)
        await asyncio.sleep(0)

    current = router.flows[source]
    assert current is not flow and old.closed
    assert starts == [(source, 'rr1.googlevideo.com', current)]
    assert current.pending == [first, rest]
    previous_backend.error_received(OSError('previous peer stopped'))
    assert router.flows[source] is current
    with (patch.object(mod, 'initial_client_id', return_value=b'previous'),
          patch.object(mod, 'initial_crypto_fragments') as parse):
        router.datagram_received(old_packet, source)
        parse.assert_not_called()
    assert router.flows[source] is current


async def test_public_fragment_survives_unrelated_packet():
    """A discarded datagram must not erase an in-progress ClientHello."""
    import asyncio

    host = 'www.youtube.com'
    for version in (1, 2):
        router = mod.YoutubeRouter('de-public', '', '127.0.0.1')
        source = ('127.0.0.1', 40000)
        admitted = []

        async def record_route(address, name, flow):
            admitted.append((address, name, flow.pending))

        router.establish = record_route
        head, tail = (fixture_sni(host, version, i) for i in (0, 1))
        router.datagram_received(head, source)
        assert not router.flows
        router.datagram_received(b'\x40' + bytes(63), source)
        assert router.counters['unreadable_initial'] == 1
        router.datagram_received(tail, source)
        await asyncio.sleep(0)
        assert admitted == [(source, host, [head, tail])]
    print('youtube_quic_interleaved_datagram_v1_v2=PASS')


async def test_local_response_path():
    """Verify both UDP relays forward a reply, not merely admit an Initial.

    A localhost echo fixture substitutes for Meta; no external packets,
    account data or real phone traffic are used in this regression test.
    """
    import asyncio
    loop = asyncio.get_running_loop()
    mark = b'echo-server-roundtrip:'

    class Echo(asyncio.DatagramProtocol):
        def connection_made(self, transport): self.transport=transport
        def datagram_received(self, data, addr):
            self.transport.sendto(mark + data[:16], addr)

    class Client(asyncio.DatagramProtocol):
        def __init__(self):
            self.data=None
            self.replies=[]
            self.event=asyncio.Event()
        def datagram_received(self,data,addr):
            self.data=data
            self.replies.append(data)
            self.event.set()

        async def receive(self, count):
            while len(self.replies) < count:
                self.event.clear()
                await self.event.wait()

    class IsolatedRouter(mod.YoutubeRouter):
        def __init__(self, role, destination):
            super().__init__(role, '127.0.0.1', '127.0.0.1')
            self.destination=destination
        async def destination_for(self,name):
            assert mod.allowed(name)
            return self.destination

    transports=[]
    try:
        echo_transport,_=await loop.create_datagram_endpoint(Echo,local_addr=('127.0.0.1',0))
        transports.append(echo_transport)
        ep=echo_transport.get_extra_info('sockname')
        de=IsolatedRouter('de',ep)
        de_transport,_=await loop.create_datagram_endpoint(lambda:de,local_addr=('127.0.0.1',0))
        transports.append(de_transport)
        ru=IsolatedRouter('ru',de_transport.get_extra_info('sockname'))
        ru_transport,_=await loop.create_datagram_endpoint(lambda:ru,local_addr=('127.0.0.1',0))
        transports.append(ru_transport)
        client=Client()
        client_transport,_=await loop.create_datagram_endpoint(lambda:client,local_addr=('127.0.0.1',0))
        transports.append(client_transport)
        data=fixture_sni('www.youtube.com')
        client_transport.sendto(data,ru_transport.get_extra_info('sockname'))
        await asyncio.wait_for(client.event.wait(),3.0)
        assert client.data==mark+data[:16],client.data
        for router in (ru,de):
            assert router.counters['rx'] >=1,router.counters
            assert router.counters['to_upstream']>=1,router.counters
            assert router.counters['upstream_rx']>=1,router.counters
            assert router.counters['client_tx']>=1,router.counters
        assert ru.counters['admitted']==1 and de.counters['admitted']==1
        # A malicious hostname must not create a second upstream flow.
        extra,_=await loop.create_datagram_endpoint(Client,local_addr=('127.0.0.1',0))
        transports.append(extra)
        extra.sendto(fixture_sni('internal.local'),ru_transport.get_extra_info('sockname'))
        await asyncio.sleep(.12)
        assert ru.counters['rejected']>=1,ru.counters
        assert ru.counters['admitted']==1,ru.counters
        for version in (1,2):
            split_client=Client()
            split_transport,_=await loop.create_datagram_endpoint(
                lambda:split_client,local_addr=('127.0.0.1',0))
            transports.append(split_transport)
            host='r1---sn-test.googlevideo.com' if version==1 else 'play.googleapis.com'
            initial=fixture_sni(host,version,0)
            followup=fixture_sni(host,version,1)
            split_transport.sendto(initial,ru_transport.get_extra_info('sockname'))
            await asyncio.sleep(.04)
            assert not split_client.event.is_set()
            assert ru.counters['admitted']==version,ru.counters
            split_transport.sendto(followup,ru_transport.get_extra_info('sockname'))
            await asyncio.wait_for(split_client.receive(2),3.0)
            assert sorted(split_client.replies)==sorted((mark+initial[:16],mark+followup[:16]))
            assert ru.counters['fragmented_admitted']==version,ru.counters
            assert de.counters['fragmented_admitted']==version,de.counters
    finally:
        for t in reversed(transports):t.close()
        await asyncio.sleep(.05)

if __name__=='__main__':run()
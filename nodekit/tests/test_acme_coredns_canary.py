import socket
import ssl
import struct
import sys
import tempfile
import time
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import acme_coredns_canary as m
import acme_local_csr as local

HOST = "nl.mnebyvpn.site"
IP = "8.8.4.4"
ID = 2345


def packet(host=HOST, ip=IP, ident=ID, owner=b"\xc0\x0c", flags=0x8180):
    return (struct.pack(">HHHHHH", ident, flags, 1, 1, 0, 0)
            + m.wire_name(host) + b"\0\1\0\1" + owner
            + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(ip))


class DNSProofTests(unittest.TestCase):
    def test_exact_compressed_answer(self):
        m.parse_answer(packet(), ID, HOST, IP)

    def test_wrong_question_owner_ip_and_id(self):
        for data in (packet(host="other.example"), packet(owner=m.wire_name("other.example")),
                     packet(ip="9.9.9.9"), packet(ident=ID+1), packet(flags=0x8380),
                     packet()+b"x", packet()[:-1]):
            with self.subTest(data=data), self.assertRaises(m.CanaryError):
                m.parse_answer(data, ID, HOST, IP)

    def test_wire_label_with_literal_dot_is_not_same_name(self):
        disguised = bytes([len(HOST)]) + HOST.encode("ascii") + b"\0"
        with self.assertRaises(m.CanaryError):
            m.parse_answer(packet(owner=disguised), ID, HOST, IP)

    def test_response_requires_recursion_and_reserved_bit_clear(self):
        for flags in (0x8100, 0x8080, 0x81c0):
            with self.subTest(flags=flags), self.assertRaises(m.CanaryError):
                m.parse_answer(packet(flags=flags), ID, HOST, IP)

    def test_receive_absolute_deadline(self):
        class SlowStream:
            def settimeout(self, value):
                pass
            def recv(self, size):
                return b"x"
        with patch.object(m.time, "monotonic", side_effect=[0, 2, 5]):
            with self.assertRaises(m.CanaryError):
                m.receive(SlowStream(), 3)

    def test_invalid_compression(self):
        with self.assertRaises(m.CanaryError):
            m.parse_answer(packet(owner=b"\xc0\xff"), ID, HOST, IP)

    def test_corefile_is_loopback_and_pins_both_files(self):
        generation = Path("/var/lib/mnebyvpn-nodekit/nl-test-01/wildcard-tls/generations") / ("a"*64)
        conf = m.corefile(generation).decode()
        self.assertIn("tls://.:18853", conf)
        self.assertIn("bind 127.0.0.1", conf)
        self.assertIn("tls " + str(generation / "fullchain.pem") + " " + str(generation / "privkey.pem"), conf)
        self.assertNotIn("0.0.0.0", conf)

    def test_unit_template_matches_reviewed_literal(self):
        path = Path(m.__file__).parent / "systemd" / m.UNIT_PATH.name
        self.assertEqual(path.read_text(), m.UNIT)


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.node = Path("/var/lib/mnebyvpn-nodekit/nl-test-01")
        self.identity = {"hostname": HOST}
        self.record = {"hostname": HOST, "certificate_sha256": "a"*64, "leaf_sha256": "b"*64}
        self.generation = self.node / "wildcard-tls" / "generations" / ("a"*64)
        self.events = []
        self.state = "stopped"

    def fake_systemctl(self, action, name):
        self.events.append((action, name))
        self.state = "stopped" if action == "stop" else "running"

    def state_of(self, node, *, run):
        return self.state

    def health(self, host, ip, leaf):
        self.events.append((host, ip, leaf))

    def callback(self, health=None):
        return m.callback(self.node, self.identity, IP, "9.9.9.9", run=self.fake_systemctl,
                          health=health or self.health, port_check=lambda: self.events.append("free"),
                          pause=lambda seconds: None)

    def test_start_restart_and_rollback_only_managed_unit(self):
        with patch.object(m, "status", side_effect=self.state_of), patch.object(
                m, "verify_binary"), patch.object(m, "put_corefile") as config, patch.object(
                local, "private_read", return_value=m.corefile(self.generation)):
            callback = self.callback()
            self.assertTrue(callback(self.generation, self.record))
            self.assertTrue(callback(self.generation, self.record))
            self.assertTrue(callback(None, None))
            self.assertEqual(config.call_count, 2)
        name = m.unit_name(self.node)
        self.assertIn(("start", name), self.events)
        self.assertIn(("restart", name), self.events)
        self.assertIn(("stop", name), self.events)
        self.assertIn((HOST, IP, "b"*64), self.events)
        self.assertTrue(any(isinstance(e, tuple) and len(e)==3
                            and e[0].endswith("."+HOST) and e[1]=="9.9.9.9" for e in self.events))

    def test_health_failure_not_acknowledged(self):
        def fail(*args):
            raise m.CanaryError("wrong leaf")
        with patch.object(m, "status", side_effect=self.state_of), patch.object(
                m, "verify_binary"), patch.object(m, "put_corefile"):
            self.assertFalse(self.callback(fail)(self.generation, self.record))

    def test_config_drift_after_probe_not_acknowledged(self):
        with patch.object(m, "status", side_effect=self.state_of), patch.object(
                m, "verify_binary"), patch.object(m, "put_corefile"), patch.object(
                local, "private_read", return_value=b"changed"):
            self.assertFalse(self.callback()(self.generation, self.record))

    def test_foreign_unit_rejected(self):
        with patch.object(m, "trusted_file", return_value=b"unexpected"):
            with self.assertRaises(m.CanaryError):
                m.status(self.node, run=lambda *a: self.fail("unexpected systemctl"))


class TLSProofTests(unittest.TestCase):
    def test_real_tls_and_dns_frame(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, cert = root / "key.pem", root / "cert.pem"
            local.write_new(key, local.command("genpkey", "-algorithm", "EC",
                                              "-pkeyopt", "ec_paramgen_curve:P-256").stdout)
            pem = local.command("req", "-x509", "-new", "-config", "/dev/null",
                                "-key", str(key), "-subj", "/CN="+HOST,
                                "-addext", "subjectAltName=DNS:"+HOST,
                                "-days", "30", "-sha256").stdout
            local.write_new(cert, pem)
            leaf = local.sha(local.command("x509", "-outform", "DER", data=pem).stdout)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # The negative fingerprint probe intentionally closes immediately
            # after handshake, before sending any DNS bytes. Do not have the
            # TLS 1.3 test server race that close with post-handshake tickets.
            # Keep the actual handshake, hostname/CA checks and fingerprint
            # rejection intact; only disable unused session resumption.
            ctx.num_tickets = 0
            ctx.load_cert_chain(cert, key)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(2)
                listener.settimeout(5)
                errors = []
                def serve():
                    try:
                        for index in range(2):
                            raw, _ = listener.accept()
                            with raw:
                                raw.settimeout(5)
                                with ctx.wrap_socket(raw, server_side=True) as conn:
                                    if index == 1:
                                        # Mismatched leaf must fail before DNS query.
                                        if conn.recv(1):
                                            raise AssertionError("Unexpected DNS query")
                                        continue
                                    length = struct.unpack(">H", m.receive(conn, 2))[0]
                                    query = m.receive(conn, length)
                                    ident = struct.unpack_from(">H", query)[0]
                                    answer = packet(ident=ident)
                                    conn.sendall(struct.pack(">H", len(answer))+answer)
                    except Exception as exc:
                        errors.append(exc)
                worker = threading.Thread(target=serve, daemon=True)
                worker.start()
                try:
                    with patch.object(m, "PORT", listener.getsockname()[1]), patch.object(m, "CAFILE", str(cert)):
                        m.probe(HOST, IP, leaf)
                        with self.assertRaises(m.CanaryError):
                            m.probe(HOST, IP, "0"*64)
                finally:
                    worker.join(timeout=12)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()

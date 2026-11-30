import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dns_writer as w
import dns_verify as v
import fleet_plan


class WriterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.calls = 0

    def run_guard(self, result="API_MATCHED", crash=False, write=True):
        parent = self

        class Adapter:
            def _add_from_inventory(self, country, fleet_root, intent_root, *, before_write, remember_operation):
                parent.calls += 1
                if write:
                    before_write()
                if crash:
                    raise RuntimeError("interrupted")
                return {"status": result}

        return w.guarded_add(Adapter(), "nl", None, None, root=self.root)

    def test_shared_lock_blocks_another_country_or_process(self):
        with w.locked(self.root) as directory:
            self.assertIsNotNone(directory)
            self.assertEqual(self.run_guard()["status"], "WAIT_LOCK")
            self.assertEqual(self.calls, 0)
        self.assertEqual(self.run_guard()["status"], "API_MATCHED")

    def test_confirmed_write_clears_fence(self):
        self.assertEqual(self.run_guard()["status"], "API_MATCHED")
        self.assertFalse((self.root / w.PENDING).exists())
        self.assertEqual(self.run_guard()["status"], "API_MATCHED")

    def test_ambiguous_write_persists_across_calls(self):
        self.assertEqual(self.run_guard("WAIT_PROVIDER")["status"], "WAIT_PROVIDER")
        self.assertTrue((self.root / w.PENDING).is_file())
        self.assertEqual(self.run_guard()["status"], "WAIT_PROVIDER")
        self.assertEqual(self.calls, 1)

    def test_interruption_retains_fence(self):
        with self.assertRaises(RuntimeError):
            self.run_guard(crash=True)
        self.assertEqual(self.run_guard()["status"], "WAIT_PROVIDER")
        self.assertEqual(self.calls, 1)

    def test_block_without_write_leaves_no_fence(self):
        self.assertEqual(self.run_guard("BLOCKED", write=False)["status"], "BLOCKED")
        self.assertFalse((self.root / w.PENDING).exists())

    def test_unsafe_lock_and_marker_rejected(self):
        target = self.root / "target"
        target.write_text("keep")
        lock = self.root / w.LOCK
        lock.symlink_to(target)
        with self.assertRaises(OSError):
            self.run_guard()
        lock.unlink()
        (self.root / w.PENDING).symlink_to(target)
        with self.assertRaises(w.WriterError):
            self.run_guard()
        self.assertEqual(target.read_text(), "keep")


class VerificationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.fleet = root / "fleet"
        self.intent = root / "intent"
        self.fleet.mkdir()
        self.intent.mkdir()
        (self.fleet / "nl.json").write_text(json.dumps({
            "schema_version": 1, "country_code": "NL", "node_id": "nl-test-01",
            "advertise_host": "nl.mnebyvpn.site", "ssh_ipv4": "8.8.4.4",
            "role": "combined", "services": fleet_plan.SERVICES,
            "listeners": fleet_plan.LISTENERS, "status": "testing",
            "automatic_bootstrap_allowed": True, "subscriber_publication_allowed": False,
            "expected_identity_public_sha256": None,
        }))
        (self.intent / "nl.json").write_text(json.dumps({
            "schema_version": 1, "node_id": "nl-test-01", "country_code": "NL",
            "zone": "mnebyvpn.site", "country_ipv4": "8.8.8.8",
            "personal_dot_ipv4": "9.9.9.9", "ttl": 300, "dns_planning_allowed": True,
        }))
        self.expected = ["ns1.example.net.", "ns2.example.net."]
        self.parent = ["p1.example.net.", "p2.example.net."]
        self.addresses = dict(zip(self.parent + self.expected,
                                  ["4.2.2.1", "4.2.2.2", "4.2.2.3", "4.2.2.4"]))
        self.host = "nl.mnebyvpn.site."
        self.zone = "mnebyvpn.site."
        self.calls = []
        self.override = lambda *args: None

    def query(self, server, name, kind, recurse):
        self.calls.append((server, name, kind, recurse))
        forced = self.override(server, name, kind, recurse)
        if forced is not None:
            return forced
        flags = frozenset(["qr", "ra"] if recurse else ["qr", "aa"])
        if server in v.ROOTS and name == "site." and kind == "NS":
            return v.Reply("NOERROR", frozenset(["qr"]),
                           authority=tuple((name, "NS", n) for n in self.parent))
        if server in [self.addresses[n] for n in self.parent] and name == self.zone and kind == "NS":
            return v.Reply("NOERROR", frozenset(["qr"]),
                           authority=tuple((name, "NS", n) for n in self.expected))
        if name in self.addresses and kind == "A" and recurse:
            return v.Reply("NOERROR", flags, ((name, "A", self.addresses[name]),))
        if name == self.zone and kind == "NS":
            return v.Reply("NOERROR", flags, tuple((name, "NS", n) for n in self.expected))
        if name in (self.host, "*." + self.host, "abcdef123456." + self.host):
            rows = ((name, "A", "8.8.8.8" if name == self.host else "9.9.9.9"),) if kind == "A" else ()
            return v.Reply("NOERROR", flags, rows)
        raise AssertionError("Unexpected query")

    def verify(self, expected=None):
        return v.verify("nl", self.fleet, self.intent,
                        self.expected if expected is None else expected,
                        query=self.query, probe_label="abcdef123456")

    def test_all_servers_and_independent_resolvers(self):
        result = self.verify()
        self.assertEqual(result["status"], "DNS_VERIFIED")
        self.assertTrue(result["authoritative_verified"])
        self.assertFalse(result["published"])
        self.assertEqual(result["authoritative_ipv4_count"], 2)
        for ip in [self.addresses[n] for n in self.expected]:
            self.assertIn((ip, "*." + self.host, "A", False), self.calls)
            self.assertIn((ip, "abcdef123456." + self.host, "AAAA", False), self.calls)
        for ip in v.RESOLVERS:
            self.assertIn((ip, "abcdef123456." + self.host, "A", True), self.calls)

    def test_wrong_delegation_fails(self):
        self.assertEqual(self.verify(["wrong.example.net."])["status"], "WAIT_DNS")

    def test_stale_authoritative_or_recursive_answer_fails(self):
        for ip in (self.addresses[self.expected[1]], v.RESOLVERS[1]):
            self.override = lambda server, name, kind, rec: (
                v.Reply("NOERROR", frozenset(["qr", "aa", "ra"]), ((name, "A", "1.2.3.4"),))
                if server == ip and name == self.host and kind == "A" else None)
            self.assertEqual(self.verify()["status"], "WAIT_DNS")

    def test_missing_aa_and_unexpected_ipv6_fail(self):
        for mode in ("flags", "ipv6"):
            self.override = lambda server, name, kind, rec: (
                v.Reply("NOERROR", frozenset(["qr"])) if mode == "flags" and
                server == self.addresses[self.expected[0]] and name == self.host and kind == "A"
                else v.Reply("NOERROR", frozenset(["qr", "aa"]), ((name, "AAAA", "2001:db8::1"),))
                if mode == "ipv6" and server == self.addresses[self.expected[0]]
                and name == self.host and kind == "AAAA" else None)
            self.assertEqual(self.verify()["status"], "WAIT_DNS")

    def test_resolver_disagreement_and_servfail(self):
        self.override = lambda server, name, kind, rec: (
            v.Reply("SERVFAIL", frozenset(["qr", "ra"])) if server == v.RESOLVERS[1]
            and name == self.expected[0] else None)
        self.assertEqual(self.verify()["status"], "WAIT_DNS")

    def test_parse_dig_header_sections_and_alias(self):
        raw = """;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42
;; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: 1, ADDITIONAL: 1
;; OPT PSEUDOSECTION:
; EDNS: version: 0
;; ANSWER SECTION:
nl.mnebyvpn.site. 300 IN A 8.8.8.8
;; AUTHORITY SECTION:
mnebyvpn.site. 300 IN NS ns1.example.net.
"""
        reply = v.parse_dig(raw)
        self.assertEqual(v.values(reply.answer, self.host, "A"), {"8.8.8.8"})
        self.assertIn("aa", reply.flags)
        with self.assertRaises(v.DNSWait):
            v.values(((self.host, "CNAME", "elsewhere.net."),), self.host, "A")
        with self.assertRaises(v.DNSWait):
            v.parse_dig("malformed")


if __name__ == "__main__":
    unittest.main()

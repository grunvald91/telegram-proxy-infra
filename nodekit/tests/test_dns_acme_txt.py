import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dns_acme_txt as m
import dns_writer as w
import fleet_plan

NAME = "_acme-challenge.nl.mnebyvpn.site."
TOKENS = ["A" * 43, "B" * 43]


class FakeAPI:
    _zone_id = "zone-test"

    def __init__(self):
        self.record = None
        self.writes = []
        self.pending = False
        self.operation = {"id": "op-1", "done": True, "response": {}}
        self.reads = 0

    def _check_zone(self):
        pass

    def _get_operation(self, op):
        return self.operation

    def _request(self, suffix, payload=None):
        if suffix.startswith(":listRecordSets?"):
            self.reads += 1
            assert parse_qs(suffix.split("?", 1)[1])["filter"] == ['name="' + NAME + '"']
            return {"recordSets": [] if self.record is None else [self.record]}
        assert suffix == ":updateRecordSets"
        self.writes.append(payload)
        assert payload["deletions"] == ([] if self.record is None else [self.record])
        self.record = payload["additions"][0] if payload["additions"] else None
        return {"id": "op-1", "done": False} if self.pending else self.operation


class ChallengeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.fleet = root / "fleet"
        self.intent = root / "intent"
        self.writer = root / "writer"
        for p in (self.fleet, self.intent, self.writer):
            p.mkdir(mode=0o700)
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
        self.api = FakeAPI()

    def change(self, action="present", order="order-1", tokens=TOKENS):
        return m.change(self.api, "nl", self.fleet, self.intent,
                        order, tokens, action, root=self.writer)

    def test_two_digests_create_and_cleanup(self):
        r = self.change()
        self.assertEqual(r["status"], "API_MATCHED")
        self.assertFalse(r["authoritative_verified"])
        self.assertFalse(r["published"])
        self.assertEqual(self.api.record["data"], ['"' + t + '"' for t in TOKENS])
        self.assertFalse(self.change()["write_attempted"])
        self.assertEqual(self.change("cleanup")["status"], "API_MATCHED")
        self.assertIsNone(self.api.record)
        self.assertEqual(self.change("cleanup")["status"], "NO_OWNERSHIP")
        self.assertEqual(len(self.api.writes), 2)

    def test_preserve_existing_ttl_description_and_values(self):
        original = {"name": NAME, "type": "TXT", "ttl": "900",
                    "description": "owner", "data": ['"other"']}
        self.api.record = original
        self.assertEqual(self.change()["status"], "API_MATCHED")
        self.assertEqual(self.api.record["ttl"], "900")
        self.assertIn('"other"', self.api.record["data"])
        self.assertEqual(self.change("cleanup")["status"], "API_MATCHED")
        self.assertEqual(self.api.record, original)

    def test_no_ownership_of_preexisting_digest(self):
        self.api.record = {"name": NAME, "type": "TXT", "ttl": "300",
                           "data": ['"' + TOKENS[0] + '"']}
        self.assertEqual(self.change()["status"], "BLOCKED")
        self.assertEqual(self.api.writes, [])

    def test_other_order_and_external_change_block(self):
        self.change()
        self.assertEqual(self.change(order="other")["status"], "BLOCKED")
        self.api.record["data"].append('"external"')
        self.assertEqual(self.change("cleanup")["status"], "BLOCKED")
        self.assertEqual(len(self.api.writes), 1)

    def test_pending_present_and_cleanup_resume_without_repost(self):
        self.api.pending = True
        self.assertEqual(self.change()["status"], "WAIT_PROVIDER")
        self.api.operation = {"id": "op-1", "done": False}
        self.assertEqual(self.change()["status"], "WAIT_PROVIDER")
        self.assertEqual(self.change("cleanup")["status"], "WAIT_PROVIDER")
        self.api.operation = {"id": "op-1", "done": True, "response": {}}
        self.assertEqual(self.change()["status"], "API_MATCHED")
        self.assertEqual(len(self.api.writes), 1)
        self.assertEqual(self.change("cleanup")["status"], "WAIT_PROVIDER")
        self.assertEqual(self.change("cleanup")["status"], "API_MATCHED")
        self.assertEqual(len(self.api.writes), 2)
        self.assertIsNone(self.api.record)

    def test_failed_operation_stays_fenced(self):
        self.api.pending = True
        self.change()
        self.api.operation = {"id": "op-1", "done": True, "error": {"code": 3}}
        self.assertEqual(self.change()["status"], "PROVIDER_FAILED")
        self.assertTrue((self.writer / w.PENDING).exists())

    def test_unknown_fence_blocks_acme(self):
        with w.locked(self.writer) as directory:
            w.arm(directory)
        self.assertEqual(self.change()["status"], "WAIT_PROVIDER")
        self.assertEqual(self.api.writes, [])

    def test_wrong_rr_type_rejected(self):
        self.api.record = {"name": NAME, "type": "CNAME", "ttl": "300",
                           "data": ["example.net."]}
        with self.assertRaises(m.ProviderError):
            self.change()
        self.assertEqual(self.api.writes, [])

    def proof(self, *, responses=None, order="order-1", tokens=TOKENS):
        self.queries = []
        def query(server, name, kind, recurse):
            self.queries.append((server, name, kind, recurse))
            if responses is not None:
                reply = responses(server, name, kind, recurse)
                if reply is not None:
                    return reply
            flags = frozenset(("qr", "ra") if recurse else ("qr", "aa"))
            return m.v.Reply("NOERROR", flags,
                             tuple((name, "TXT", '"' + token + '"') for token in TOKENS))
        with patch.object(m.v, "discover_authority", return_value=["4.2.2.1", "4.2.2.2"]):
            return m.verify_propagation(self.api, "nl", self.fleet, self.intent,
                                        order, tokens, ["ns1.example.net."],
                                        root=self.writer, query=query)

    def test_txt_proof_requires_ownership_and_all_endpoints(self):
        self.assertEqual(self.proof()["status"], "NO_OWNERSHIP")
        self.change()
        result = self.proof()
        self.assertEqual(result["status"], "TXT_VERIFIED")
        self.assertTrue(result["acme_txt_verified"])
        self.assertFalse(result["published"])
        self.assertFalse(result["write_attempted"])
        self.assertEqual(len(self.queries), 4)
        self.assertEqual(len(self.api.writes), 1)

    def test_txt_proof_rejects_substring_case_and_split_records(self):
        self.change()
        variants = ['"' + TOKENS[1].lower() + '"',
                    '"prefix' + TOKENS[1] + '"',
                    '"' + TOKENS[1][:20] + '" "' + TOKENS[1][20:] + '"']
        for value in variants:
            def reply(server, name, kind, recurse):
                if server == "4.2.2.2":
                    return m.v.Reply("NOERROR", frozenset(("qr", "aa")),
                                     ((name, "TXT", '"' + TOKENS[0] + '"'),
                                      (name, "TXT", value)))
            with self.subTest(value=value):
                self.assertEqual(self.proof(responses=reply)["status"], "WAIT_DNS")

    def test_txt_proof_waits_for_recursive_cache_and_rejects_alias(self):
        self.change()
        for record in ((), ((NAME, "CNAME", "other.example."),)):
            def reply(server, name, kind, recurse):
                if server == m.v.RESOLVERS[1]:
                    return m.v.Reply("NOERROR", frozenset(("qr", "ra")), record)
            self.assertEqual(self.proof(responses=reply)["status"], "WAIT_DNS")

    def test_txt_proof_requires_authoritative_flag(self):
        self.change()
        def reply(server, name, kind, recurse):
            if not recurse:
                return m.v.Reply("NOERROR", frozenset(("qr",)),
                                 tuple((name, "TXT", '"' + t + '"') for t in TOKENS))
        self.assertEqual(self.proof(responses=reply)["status"], "WAIT_DNS")

    def test_txt_proof_blocks_changed_order_provider_and_pending(self):
        self.change()
        self.assertEqual(self.proof(order="other")["status"], "BLOCKED")
        self.api.record["data"].append('"external"')
        self.assertEqual(self.proof()["status"], "BLOCKED")
        with w.locked(self.writer) as directory:
            w.arm(directory)
        self.assertEqual(self.proof()["status"], "WAIT_PROVIDER")

    def test_dig_parser_preserves_txt_case(self):
        raw = (';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42\n'
               ';; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n'
               ';; ANSWER SECTION:\n' + NAME + ' 300 IN TXT "AbC_DeF"\n')
        self.assertEqual(m.v.parse_dig(raw).answer, ((NAME, "TXT", '"AbC_DeF"'),))

    def test_unconfirmed_receipt_does_not_claim_external_txt(self):
        # Crash after saving intent but before the fence or provider POST.
        with patch.object(w, "arm", side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):
                self.change()
        self.api.record = {"name": NAME, "type": "TXT", "ttl": "300",
                           "data": ['"' + t + '"' for t in TOKENS]}
        self.assertEqual(self.change()["status"], "BLOCKED")
        self.assertEqual(self.proof()["status"], "NO_OWNERSHIP")
        self.assertEqual(self.change("cleanup")["status"], "NO_OWNERSHIP")
        self.assertEqual(self.api.writes, [])

    def test_missing_operation_id_never_confirms_ownership(self):
        self.api.operation = {"done": True, "response": {}}
        self.assertEqual(self.change()["status"], "WAIT_PROVIDER")
        self.assertFalse((self.writer / "nl.acme-txt-confirmed.json").exists())
        self.assertEqual(self.proof()["status"], "WAIT_PROVIDER")
        self.assertEqual(len(self.api.writes), 1)

    def test_incomplete_dns_header_rejected(self):
        raw = (';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42\n'
               ';; flags: qr aa; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0\n'
               ';; ANSWER SECTION:\n' + NAME + ' 300 IN TXT "AbC_DeF"\n')
        with self.assertRaises(m.v.DNSWait):
            m.v.parse_dig(raw)

    def test_confirmed_order_does_not_recreate_removed_records(self):
        self.assertEqual(self.change()["status"], "API_MATCHED")
        self.api.record = None
        self.assertEqual(self.change()["status"], "BLOCKED")
        self.assertEqual(len(self.api.writes), 1)

    def test_invalid_digest_or_order_rejected(self):
        for order, tokens in (("../bad", TOKENS), ("ok", ["bad"]), ("ok", [TOKENS[0]] * 2)):
            with self.subTest(order=order), self.assertRaises(ValueError):
                self.change(order=order, tokens=tokens)
        self.assertEqual(self.api.writes, [])


if __name__ == "__main__":
    unittest.main()

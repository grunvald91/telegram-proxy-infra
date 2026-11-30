import json
from pathlib import Path
import sys
import tempfile
import unittest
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

    def test_invalid_digest_or_order_rejected(self):
        for order, tokens in (("../bad", TOKENS), ("ok", ["bad"]), ("ok", [TOKENS[0]] * 2)):
            with self.subTest(order=order), self.assertRaises(ValueError):
                self.change(order=order, tokens=tokens)
        self.assertEqual(self.api.writes, [])


if __name__ == "__main__":
    unittest.main()

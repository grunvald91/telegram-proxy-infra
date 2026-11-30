import json
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dns_yandex as m
import fleet_plan


class FakeYandex(m.YandexDNS):
    def __init__(self):
        super().__init__("zone-test", "fake-token")
        self.records = []
        self.calls = []
        self.zone = {"id": "zone-test", "zone": "mnebyvpn.site.", "publicVisibility": {}}
        self.mode = "ok"
        self.pages = None
        self.on_list = None
        self.reads = 0

    def _request(self, suffix="", payload=None):
        self.calls.append((suffix, payload))
        if suffix == "":
            return self.zone
        if suffix.startswith(":listRecordSets?"):
            self.reads += 1
            if self.on_list:
                self.on_list(self)
            token = urllib.parse.parse_qs(suffix.split("?", 1)[1]).get("pageToken", [""])[0]
            if self.pages is not None:
                return self.pages[token]
            return {"recordSets": list(self.records)}
        if suffix != ":updateRecordSets":
            raise AssertionError("Unexpected API operation")
        if self.mode == "error":
            raise m.ProviderError("uncertain")
        self.records.extend(payload["additions"])
        if self.mode == "timeout_after_write":
            raise m.ProviderError("uncertain")
        if self.mode == "pending":
            return {"done": False}
        return {"done": True, "response": {}}

    @property
    def writes(self):
        return [p for s, p in self.calls if p is not None]


class CandidateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.fleet = root / "fleet"
        self.intent = root / "intent"
        self.writer = root / "writer"
        self.writer.mkdir(mode=0o700)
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
        self.api = FakeYandex()

    def run_add(self):
        return self.api.add_from_inventory("nl", self.fleet, self.intent, writer_root=self.writer)

    @staticmethod
    def rr(name="nl.mnebyvpn.site.", kind="A", value="8.8.8.8"):
        return {"name": name, "type": kind, "data": [value], "ttl": "300"}

    def test_add_only_and_second_run_noop(self):
        report = self.run_add()
        self.assertEqual(report["status"], "API_MATCHED")
        self.assertIs(report["authoritative_verified"], False)
        self.assertIs(report["published"], False)
        self.assertEqual(len(self.api.writes), 1)
        self.assertEqual(self.api.writes[0], {
            "additions": [self.rr(), self.rr("*.nl.mnebyvpn.site.", value="9.9.9.9")],
            "deletions": []})
        self.assertIs(self.run_add()["write_attempted"], False)
        self.assertEqual(len(self.api.writes), 1)

    def test_existing_conflict_blocks_all_writes(self):
        self.api.records = [self.rr(value="1.1.1.1")]
        self.assertEqual(self.run_add()["status"], "BLOCKED")
        self.assertEqual(self.api.writes, [])

    def test_pending_and_ambiguous_do_not_retry(self):
        for mode in ("error", "pending", "timeout_after_write"):
            with self.subTest(mode=mode):
                self.api = FakeYandex()
                self.writer = self.writer.parent / mode
                self.writer.mkdir(mode=0o700)
                self.api.mode = mode
                result = self.run_add()
                self.assertEqual(result["status"], "WAIT_PROVIDER")
                self.assertEqual(len(self.api.writes), 1)
                self.assertIs(result["authoritative_verified"], False)
                if mode == "timeout_after_write":
                    self.assertEqual(self.run_add()["status"], "WAIT_PROVIDER")
                    self.assertEqual(len(self.api.writes), 1)

    def test_zone_scope_checked(self):
        for changes in ({"zone": "other.example."}, {"id": "wrong"},
                        {"publicVisibility": None}, {"privateVisibility": {}}):
            self.api = FakeYandex()
            self.api.zone.update(changes)
            with self.subTest(changes=changes), self.assertRaises(m.ProviderError):
                self.run_add()
            self.assertEqual(self.api.writes, [])

    def test_paginated_conflict_not_ignored(self):
        self.api.pages = {
            "": {"recordSets": [self.rr("de.mnebyvpn.site.")], "nextPageToken": "second"},
            "second": {"recordSets": [self.rr(value="1.1.1.1")]},
        }
        self.assertEqual(self.run_add()["status"], "BLOCKED")
        self.assertEqual(self.api.writes, [])
        self.api.pages["second"]["nextPageToken"] = "second"
        with self.assertRaises(m.ProviderError):
            self.run_add()

    def test_second_read_detects_race(self):
        def insert(api):
            if api.reads == 2:
                api.records.append(self.rr(value="1.1.1.1"))
        self.api.on_list = insert
        self.assertEqual(self.run_add()["status"], "BLOCKED")
        self.assertEqual(self.api.writes, [])

    def test_explicit_descendant_requires_review(self):
        self.api.records = [self.rr("existing.nl.mnebyvpn.site.")]
        with self.assertRaises(m.ProviderError):
            self.run_add()
        self.assertEqual(self.api.writes, [])

    def test_foreign_zone_or_invalid_ttl_rejected(self):
        for rr in (self.rr("other.example."), dict(self.rr(), ttl=True)):
            self.api.records = [rr]
            with self.assertRaises(m.ProviderError):
                self.run_add()
            self.assertEqual(self.api.writes, [])

    def test_unchanged_provider_readback_is_not_success(self):
        self.api.on_list = lambda api: api.records.clear() if api.reads == 3 else None
        self.assertEqual(self.run_add()["status"], "WAIT_PROVIDER")


if __name__ == "__main__":
    unittest.main()

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dns_plan as m
import fleet_plan


class DNSPlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fleet = self.root / "fleet"
        self.intent = self.root / "intent"
        self.fleet.mkdir()
        self.intent.mkdir()
        self.row = {
            "schema_version": 1, "country_code": "NL",
            "node_id": "nl-test-01", "advertise_host": "nl.mnebyvpn.site",
            "ssh_ipv4": "8.8.4.4", "role": "combined",
            "services": fleet_plan.SERVICES, "listeners": fleet_plan.LISTENERS,
            "status": "testing", "automatic_bootstrap_allowed": True,
            "subscriber_publication_allowed": False,
            "expected_identity_public_sha256": None,
        }
        self.desired = {
            "schema_version": 1, "node_id": "nl-test-01",
            "country_code": "NL", "zone": m.ZONE, "country_ipv4": "8.8.8.8",
            "personal_dot_ipv4": "9.9.9.9", "ttl": 300,
            "dns_planning_allowed": True,
        }
        self.host = "nl.mnebyvpn.site"
        self.wild = "*." + self.host
        self.snapshot = {"zone": m.ZONE, "names": {self.host: [], self.wild: []}}
        self.write()

    def write(self):
        (self.fleet / "nl.json").write_text(json.dumps(self.row))
        (self.intent / "nl.json").write_text(json.dumps(self.desired))

    def run_plan(self):
        return m.plan("nl", self.fleet, self.intent, self.snapshot)

    @staticmethod
    def rr(kind="A", values=None, proxied=False, ttl=600):
        return {"type": kind, "values": ["8.8.8.8"] if values is None else values,
                "ttl": ttl, "proxied": proxied}

    def test_missing_records_create_only_dns_only_ipv4(self):
        out = self.run_plan()
        self.assertEqual(out["status"], "PLANNED")
        self.assertEqual([r["value"] for r in out["create_candidates"]],
                         ["8.8.8.8", "9.9.9.9"])
        self.assertTrue(all(r["type"] == "A" and not r["proxied"]
                            for r in out["create_candidates"]))
        for key in ("provider_verified", "applied", "published"):
            self.assertIs(out[key], False)

    def test_existing_exact_match_kept_even_with_different_ttl(self):
        self.snapshot["names"][self.host] = [self.rr(), self.rr("TXT", ["unrelated"])]
        self.snapshot["names"][self.wild] = [self.rr(values=["9.9.9.9"])]
        out = self.run_plan()
        self.assertEqual(out["create_candidates"], [])
        self.assertEqual([r["action"] for r in out["records"]], ["NOOP", "NOOP"])

    def test_conflict_blocks_entire_plan(self):
        for record in [self.rr(values=["1.1.1.1"]), self.rr(proxied=True),
                       self.rr(values=["8.8.8.8", "1.1.1.1"]),
                       self.rr("CNAME", ["other.example."]),
                       self.rr("AAAA", ["2001:db8::1"]),
                       self.rr("NS", ["ns.example."]),
                       self.rr("DNAME", ["other.example."])]:
            with self.subTest(record=record):
                self.snapshot["names"][self.wild] = [record]
                out = self.run_plan()
                self.assertEqual(out["status"], "BLOCKED")
                self.assertEqual(out["create_candidates"], [])

    def test_missing_or_extra_exact_names_rejected(self):
        for names in [{self.host: []}, {self.host: [], self.wild: [], "de.mnebyvpn.site": []}]:
            self.snapshot["names"] = names
            with self.assertRaises(m.PlanError):
                self.run_plan()

    def test_duplicate_rrset_and_invalid_values_rejected(self):
        for records in [[self.rr(), self.rr()], [self.rr(values=["8.8.8.8"] * 2)],
                        [self.rr(values=["not-an-ip"])], [self.rr(ttl=True)],
                        [self.rr(values=[])], [self.rr(proxied=None)]]:
            self.snapshot["names"][self.host] = records
            with self.subTest(records=records), self.assertRaises(ValueError):
                self.run_plan()

    def test_intent_must_match_approved_inventory(self):
        baseline = dict(self.desired)
        for change in [{"zone": "other.example"}, {"node_id": "wrong"},
                       {"country_code": "DE"}, {"dns_planning_allowed": False},
                       {"ttl": True}, {"ttl": 5}, {"personal_dot_ipv4": "127.0.0.1"},
                       {"country_ipv4": "224.0.0.1"}, {"country_ipv4": "2001:db8::1"}]:
            self.desired = dict(baseline, **change)
            self.write()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.run_plan()

    def test_inventory_refuses_protected_and_unapproved_nodes(self):
        for change in [{"ssh_ipv4": "188.120.254.223"},
                       {"subscriber_publication_allowed": True},
                       {"automatic_bootstrap_allowed": False}]:
            self.row.update(change)
            self.write()
            with self.assertRaises(ValueError):
                self.run_plan()
            self.row.update(ssh_ipv4="8.8.4.4",
                            subscriber_publication_allowed=False,
                            automatic_bootstrap_allowed=True)

    def test_missing_intent_and_duplicate_json_rejected(self):
        path = self.intent / "nl.json"
        path.unlink()
        with self.assertRaises(m.PlanError):
            self.run_plan()
        path.write_text('{"zone":"mnebyvpn.site","zone":"other.example"}')
        with self.assertRaises(m.PlanError):
            self.run_plan()


if __name__ == "__main__":
    unittest.main()

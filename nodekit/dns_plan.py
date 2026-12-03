#!/usr/bin/env python3
"""Offline DNS reconciliation plan for an approved Nodekit inventory entry.

No network access, DNS changes, secrets or ACME issuance. Provider adapters
must supply complete exact-name RRsets, re-read them before any future apply,
and independently verify authoritative DNS. Existing records are never replaced.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys

import fleet_plan

ZONE = "mnebyvpn.site"
ROOT = Path(__file__).resolve().parent / "dns-intent"
TYPES = re.compile(r"[A-Z][A-Z0-9]{0,15}\Z")


class PlanError(ValueError):
    pass


def load_json(path: Path, limit: int):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise PlanError("Missing, unsafe or oversized JSON input")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise PlanError("Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def ipv4(value):
    if not isinstance(value, str):
        raise PlanError("IPv4 must be a string")
    parsed = ipaddress.IPv4Address(value)
    if str(parsed) != value or not parsed.is_global or parsed.is_multicast:
        raise PlanError("Expected canonical public unicast IPv4")
    return value


def load_intent(country: str, fleet_root: Path, intent_root: Path) -> dict:
    # Existing validator owns country/target approval and protected host rules.
    policy, spec = fleet_plan.inventory(fleet_root, country)
    raw = load_json(intent_root / (country + ".json"), 4096)
    fields = {"schema_version", "node_id", "country_code", "zone",
              "country_ipv4", "personal_dot_ipv4", "ttl",
              "dns_planning_allowed"}
    if not isinstance(raw, dict) or set(raw) != fields:
        raise PlanError("Invalid DNS intent fields")
    if (type(raw["schema_version"]) is not int or raw["schema_version"] != 1
            or raw["node_id"] != spec["node_id"]
            or raw["country_code"] != policy["country_code"]
            or raw["zone"] != ZONE or raw["dns_planning_allowed"] is not True):
        raise PlanError("DNS intent is not explicitly approved for this inventory")
    # No inference from SSH IP: public ingress and DoT can differ.
    country_ip = ipv4(raw["country_ipv4"])
    dot_ip = ipv4(raw["personal_dot_ipv4"])
    ttl = raw["ttl"]
    if type(ttl) is not int or not 60 <= ttl <= 3600:
        raise PlanError("TTL must be an integer in 60..3600")
    return {"node_id": spec["node_id"], "country_code": policy["country_code"],
            "host": spec["advertise_host"], "country_ipv4": country_ip,
            "personal_dot_ipv4": dot_ip, "ttl": ttl}


def plan(country: str, fleet_root: Path, intent_root: Path, snapshot: dict) -> dict:
    intent = load_intent(country, fleet_root, intent_root)
    host = intent["host"]
    desired = {host: intent["country_ipv4"], "*." + host: intent["personal_dot_ipv4"]}
    # A snapshot is supplied by a trusted operator/provider adapter. Explicit
    # empty arrays mean an observed absent exact name, not a missing response.
    if (not isinstance(snapshot, dict) or set(snapshot) != {"zone", "names"}
            or snapshot["zone"] != ZONE or not isinstance(snapshot["names"], dict)
            or set(snapshot["names"]) != set(desired)):
        raise PlanError("Require complete exact-name observations for both records")
    rows = []
    blocked = False
    for name, address in desired.items():
        sets = snapshot["names"][name]
        if not isinstance(sets, list):
            raise PlanError("Invalid RRset list")
        observed = {}
        for record in sets:
            if not isinstance(record, dict) or set(record) != {"type", "values", "ttl", "proxied"}:
                raise PlanError("Invalid normalized RRset")
            kind, values = record["type"], record["values"]
            ttl, proxied = record["ttl"], record["proxied"]
            if (not isinstance(kind, str) or not TYPES.fullmatch(kind)
                    or kind in observed or not isinstance(values, list) or not values
                    or any(not isinstance(v, str) or not v or len(v) > 4096 for v in values)
                    or len(set(values)) != len(values)
                    or type(ttl) is not int or not 0 <= ttl <= 2147483647
                    or type(proxied) is not bool):
                raise PlanError("Ambiguous or invalid normalized RRset")
            if kind == "A":
                for value in values:
                    ipv4(value)
            observed[kind] = record
        existing = observed.get("A")
        # Explicitly reject competing CNAME, IPv6 or delegated zone. Never
        # remove unrelated records or turn a proxied record into DNS-only.
        if any(kind in observed for kind in ("CNAME", "AAAA", "NS", "DNAME")):
            action, reason = "BLOCK", "incompatible_record_type"
        elif existing is None:
            action, reason = "CREATE", "absent_A"
        elif existing["values"] == [address] and not existing["proxied"]:
            action, reason = "NOOP", "matching_dns_only_A"
        else:
            action, reason = "BLOCK", "existing_A_differs_or_proxied"
        blocked |= action == "BLOCK"
        rows.append({"name": name, "type": "A", "value": address,
                     "ttl": intent["ttl"], "proxied": False,
                     "action": action, "reason": reason})
    # No actionable writes in a partial/conflicting plan.
    return {"schema_version": 1, "zone": ZONE, "node_id": intent["node_id"],
            "status": "BLOCKED" if blocked else "PLANNED",
            "records": rows, "create_candidates": [] if blocked else
            [row for row in rows if row["action"] == "CREATE"],
            "provider_verified": False, "applied": False, "published": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--country", required=True)
    parser.add_argument("--snapshot", required=True, type=Path)
    parser.add_argument("--fleet-root", type=Path, default=fleet_plan.ROOT)
    parser.add_argument("--intent-root", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        output = plan(args.country, args.fleet_root, args.intent_root,
                      load_json(args.snapshot, 128 * 1024))
        print(json.dumps(output, sort_keys=True))
        return 2 if output["status"] == "BLOCKED" else 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print("dns_plan_error=" + type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

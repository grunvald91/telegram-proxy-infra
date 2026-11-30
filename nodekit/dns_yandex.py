#!/usr/bin/env python3
"""Candidate Yandex Cloud DNS adapter. No CLI, workflow or live invocation.

Only strict add-if-absent updates; never upsert/delete/replace. Provider
readback is not authoritative DNS proof. Caller must serialize zone writes,
use reviewed intent and separately verify delegation/propagation before release.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

import dns_plan
import dns_writer

BASE = "https://dns.api.cloud.yandex.net/dns/v1/zones/"
OPERATIONS = "https://operation.api.cloud.yandex.net/operations/"
IDENT = re.compile(r"[a-zA-Z0-9_-]{1,128}\Z")
MAX_RESPONSE = 4 * 1024 * 1024


class ProviderError(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class YandexDNS:
    def __init__(self, zone_id, token, *, opener=None):
        if not isinstance(zone_id, str) or not IDENT.fullmatch(zone_id):
            raise ProviderError("Invalid zone ID")
        if (not isinstance(token, str) or not token or len(token) > 16384
                or any(ord(c) < 33 or ord(c) > 126 for c in token)):
            raise ProviderError("Invalid IAM token")
        self._zone_id = zone_id
        self._token = token
        # Do not route bearer credentials via implicit environment proxies.
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect())

    def _request(self, suffix="", payload=None):
        return self._request_url(BASE + self._zone_id + suffix, payload)

    def _request_url(self, url, payload=None):
        request = urllib.request.Request(
            url, data=None if payload is None else json.dumps(payload).encode(),
            headers={"Authorization": "Bearer " + self._token,
                     "Content-Type": "application/json", "Accept": "application/json"},
            method="GET" if payload is None else "POST")
        try:
            with self._opener.open(request, timeout=15) as response:
                raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise ProviderError("Oversized DNS response")
            obj = json.loads(raw)
        except (OSError, ValueError) as exc:
            # Do not retain server error body, URL, auth header or secret.
            raise ProviderError("DNS API response unavailable or invalid") from None
        if not isinstance(obj, dict):
            raise ProviderError("Unexpected DNS response")
        return obj

    def _check_zone(self):
        zone = self._request()
        if (zone.get("id") != self._zone_id
                or zone.get("zone") != dns_plan.ZONE + "."
                or not isinstance(zone.get("publicVisibility"), dict)
                or zone.get("privateVisibility") is not None):
            raise ProviderError("Expected the configured public-only zone")

    def snapshot(self, host):
        if not re.fullmatch(r"[a-z]{2}\.mnebyvpn\.site", host):
            raise ProviderError("Invalid regional hostname")
        self._check_zone()
        names = {host: [], "*." + host: []}
        seen = set()
        token = ""
        for _ in range(100):
            query = urllib.parse.urlencode({"pageSize": 1000, "pageToken": token})
            page = self._request(":listRecordSets?" + query)
            records = page.get("recordSets", [])
            if not isinstance(records, list) or len(records) > 1000:
                raise ProviderError("Invalid record page")
            for row in records:
                if not isinstance(row, dict):
                    raise ProviderError("Invalid provider RRset")
                raw = row.get("name")
                if not isinstance(raw, str) or not raw.endswith("."):
                    raise ProviderError("Expected absolute DNS name")
                name = raw[:-1].lower()
                if name != dns_plan.ZONE and not name.endswith("." + dns_plan.ZONE):
                    raise ProviderError("Record outside zone")
                if name not in names:
                    # Do not silently assume wildcard coverage across an
                    # existing descendant or delegated region. A future
                    # authoritative checker can handle explicit exceptions.
                    if name == "_acme-challenge." + host and row.get("type") == "TXT":
                        # The exact reserved ACME challenge name is managed
                        # by the shared writer; it does not shadow personal
                        # one-label customer hostnames.
                        continue
                    if name.endswith("." + host):
                        raise ProviderError("Existing descendant requires review")
                    continue
                ttl = row.get("ttl")
                if not isinstance(ttl, str) or not re.fullmatch(r"[0-9]{1,10}", ttl):
                    raise ProviderError("Invalid RRset TTL")
                names[name].append({"type": row.get("type"), "values": row.get("data"),
                                    "ttl": int(ttl), "proxied": False})
            token = page.get("nextPageToken", "")
            if not isinstance(token, str) or len(token) > 1000 or token in seen:
                raise ProviderError("Invalid pagination token")
            if not token:
                return {"zone": dns_plan.ZONE, "names": names}
            seen.add(token)
        raise ProviderError("Incomplete DNS snapshot")

    def add_from_inventory(self, country, fleet_root, intent_root, *, writer_root=dns_writer.ROOT):
        return dns_writer.guarded_add(self, country, fleet_root, intent_root, root=writer_root)

    def _add_from_inventory(self, country, fleet_root, intent_root, *, before_write, remember_operation):
        # Recompute from provider data and approved local inventory; never
        # accept a caller-provided list of arbitrary names or operations.
        intent = dns_plan.load_intent(country, fleet_root, intent_root)
        plan = dns_plan.plan(country, fleet_root, intent_root, self.snapshot(intent["host"]))
        if plan["status"] == "BLOCKED":
            return _report("BLOCKED", plan, False)
        candidates = plan["create_candidates"]
        if not candidates:
            return _report("API_MATCHED", plan, False)
        # Recheck both names immediately before mutation. Same-type races
        # are rejected by strict updateRecordSets; other concurrent writers
        # must be excluded by the controller's zone lock.
        latest = dns_plan.plan(country, fleet_root, intent_root, self.snapshot(intent["host"]))
        if latest["status"] == "BLOCKED":
            return _report("BLOCKED", latest, False)
        if latest["records"] != plan["records"]:
            return _report("REPLAN_REQUIRED", latest, False)
        additions = [{"name": row["name"] + ".", "type": "A",
                      "ttl": str(row["ttl"]), "data": [row["value"]]}
                     for row in candidates]
        self._check_zone()
        before_write()
        try:
            operation = self._request(":updateRecordSets",
                                      {"additions": additions, "deletions": []})
            operation_id = operation.get("id")
            if not isinstance(operation_id, str) or not IDENT.fullmatch(operation_id):
                return _report("WAIT_PROVIDER", latest, True)
            remember_operation(self._operation_context(country, latest, operation_id))
            # HTTP success does not prove the asynchronous operation succeeded.
            if (operation.get("done") is not True or "error" in operation
                    or not isinstance(operation.get("response"), dict)):
                return _report("WAIT_PROVIDER", latest, True)
        except ProviderError:
            # Ambiguous outcome: no automatic second write. The next
            # reconciliation must first obtain a fresh provider snapshot.
            return _report("WAIT_PROVIDER", latest, True)
        try:
            verified = dns_plan.plan(country, fleet_root, intent_root, self.snapshot(intent["host"]))
        except (ProviderError, OSError, ValueError, TypeError, KeyError):
            return _report("WAIT_PROVIDER", latest, True)
        if verified["status"] == "BLOCKED":
            return _report("BLOCKED", verified, True)
        before = self._desired(latest)
        after = self._desired(verified)
        if before != after:
            return _report("REPLAN_REQUIRED", verified, True)
        return _report("API_MATCHED" if not verified["create_candidates"]
                       else "WAIT_PROVIDER", verified, True)

    @staticmethod
    def _desired(plan):
        return [{key: row[key] for key in ("name", "type", "value", "ttl", "proxied")}
                for row in plan["records"]]

    def _operation_context(self, country, plan, operation_id):
        return {"schema_version": 1, "provider": "yandex", "zone_id": self._zone_id,
                "country": country, "node_id": plan["node_id"],
                "desired": self._desired(plan), "operation_id": operation_id}

    def _get_operation(self, operation_id):
        if not isinstance(operation_id, str) or not IDENT.fullmatch(operation_id):
            raise ProviderError("Invalid operation ID")
        return self._request_url(OPERATIONS + operation_id)

    def _recover_operation(self, country, fleet_root, intent_root, context):
        # No POST or deletion on recovery. Only the original, unchanged
        # approved deployment can resolve its own journal.
        waiting = {"status": "WAIT_PROVIDER", "authoritative_verified": False,
                   "published": False, "write_attempted": False}
        if (set(context) != {"schema_version", "provider", "zone_id", "country",
                             "node_id", "desired", "operation_id"}
                or type(context["schema_version"]) is not int
                or context["schema_version"] != 1
                or context["provider"] != "yandex"
                or context["zone_id"] != self._zone_id
                or context["country"] != country
                or not isinstance(context["operation_id"], str)
                or not IDENT.fullmatch(context["operation_id"])):
            return waiting
        try:
            intent = dns_plan.load_intent(country, fleet_root, intent_root)
            plan = dns_plan.plan(country, fleet_root, intent_root, self.snapshot(intent["host"]))
            if (context["node_id"] != plan["node_id"]
                    or context["desired"] != self._desired(plan)):
                return _report("REPLAN_REQUIRED", plan, False)
            operation = self._get_operation(context["operation_id"])
            if operation.get("id") != context["operation_id"]:
                return waiting
            if operation.get("done") is not True:
                return waiting
            if "error" in operation:
                # Terminal failure still requires explicit review: partial
                # effects or a conflicting external writer cannot be assumed away.
                return _report("PROVIDER_FAILED", plan, False)
            if not isinstance(operation.get("response"), dict):
                return waiting
            verified = dns_plan.plan(country, fleet_root, intent_root,
                                     self.snapshot(intent["host"]))
            if (verified["node_id"] != context["node_id"]
                    or self._desired(verified) != context["desired"]):
                return _report("REPLAN_REQUIRED", verified, False)
            if verified["status"] == "BLOCKED":
                return _report("BLOCKED", verified, False)
            if verified["create_candidates"]:
                return _report("WAIT_PROVIDER", verified, False)
            return _report("API_MATCHED", verified, False)
        except (ProviderError, OSError, ValueError, TypeError, KeyError):
            return waiting


def _report(status, plan, attempted):
    return {"schema_version": 1, "status": status, "node_id": plan["node_id"],
            "records": plan["records"], "write_attempted": attempted,
            "authoritative_verified": False, "published": False}

"""Controller-only candidate ACME TXT lifecycle. No ACME client or live caller.

One active order per reviewed regional hostname. Preserve the complete
preexisting TXT RRset, including its TTL and description. Add all requested
digests together, restore only the exact owned addition, and fail closed
on conflicts. The shared DNS writer fence covers asynchronous operations.
"""
import json
import os
import re
import urllib.parse
import time

import dns_plan
import dns_verify as v
import dns_writer as w
from dns_yandex import ProviderError, IDENT

TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
ORDER = re.compile(r"[a-zA-Z0-9_-]{1,100}\Z")


def report(status, attempted=False):
    return {"status": status, "write_attempted": attempted,
            "authoritative_verified": False, "published": False}


def rrset(row, name):
    if (not isinstance(row, dict) or not {"name", "type", "ttl", "data"} <= set(row)
            or set(row) - {"name", "type", "ttl", "data", "description"}
            or row["name"] != name or row["type"] != "TXT"
            or not isinstance(row["ttl"], str) or not re.fullmatch(r"[0-9]{1,10}", row["ttl"])
            or int(row["ttl"]) > 2147483647
            or not isinstance(row["data"], list) or not 1 <= len(row["data"]) <= 100
            or any(not isinstance(x, str) or not 1 <= len(x) <= 1024 for x in row["data"])
            or len(set(row["data"])) != len(row["data"])
            or not isinstance(row.get("description", ""), str)):
        raise ProviderError("Invalid exact TXT RRset")
    return dict(row, data=sorted(row["data"]))


def read_txt(api, name):
    api._check_zone()
    token = ""
    seen = set()
    result = None
    for _ in range(100):
        query = urllib.parse.urlencode({"pageSize": 1000, "pageToken": token,
                                        "filter": 'name="' + name + '"'})
        page = api._request(":listRecordSets?" + query)
        rows = page.get("recordSets", [])
        if not isinstance(rows, list) or len(rows) > 1000:
            raise ProviderError("Invalid TXT snapshot")
        for row in rows:
            if not isinstance(row, dict) or row.get("name") != name:
                raise ProviderError("Unexpected filtered record")
            # No aliases or delegation at the challenge name. Refuse any
            # other type rather than infer that it is safe to modify.
            if row.get("type") != "TXT" or result is not None:
                raise ProviderError("Conflicting challenge RRset")
            result = rrset(row, name)
        token = page.get("nextPageToken", "")
        if not isinstance(token, str) or len(token) > 1000 or token in seen:
            raise ProviderError("Invalid TXT pagination")
        if not token:
            return result
        seen.add(token)
    raise ProviderError("Incomplete TXT snapshot")


def canonical(row):
    if row is None:
        return None
    return dict(row, description=row.get("description", ""), data=sorted(row["data"]))


def equal(left, right):
    return canonical(left) == canonical(right)


def read_receipt(directory, filename):
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW |
                     os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        meta = os.fstat(fd)
        if not w.private(meta) or not 1 <= meta.st_size <= 16384:
            raise w.WriterError("Unsafe ACME receipt")
        raw = os.read(fd, 16385)
        if len(raw) != meta.st_size:
            raise w.WriterError("Changed ACME receipt")
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise w.WriterError("Invalid ACME receipt")
        return obj
    finally:
        os.close(fd)


def save_receipt(directory, filename, receipt):
    raw = json.dumps(receipt, sort_keys=True).encode()
    if len(raw) > 16384:
        raise w.WriterError("ACME receipt exceeds limit")
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    os.fsync(directory)


def augmented(base, name, tokens):
    # The API uses DNS presentation-format strings. Accept both unquoted
    # and quoted forms when detecting preexisting ownership collisions.
    data = [] if base is None else base["data"]
    if any(t in data or '"' + t + '"' in data for t in tokens):
        raise ProviderError("Challenge value already exists; ownership unknown")
    if len(data) + len(tokens) > 100:
        raise ProviderError("TXT RRset full")
    row = {"name": name, "type": "TXT", "ttl": "300", "data": []} if base is None else dict(base)
    row["data"] = sorted(data + ['"' + t + '"' for t in tokens])
    return row


def change(api, country, fleet_root, intent_root, order_id, tokens, action, *, root=w.ROOT):
    """Trusted controller call only; order_id and digests come from ACME order.

    Returns API_MATCHED, WAIT_PROVIDER, WAIT_LOCK, BLOCKED, NO_OWNERSHIP,
    or PROVIDER_FAILED. API_MATCHED does not authorize ACME validation.
    """
    intent = dns_plan.load_intent(country, fleet_root, intent_root)
    if (not isinstance(order_id, str) or not ORDER.fullmatch(order_id)
            or not isinstance(tokens, (list, tuple)) or not 1 <= len(tokens) <= 2
            or any(not isinstance(t, str) or not TOKEN.fullmatch(t) for t in tokens)
            or len(set(tokens)) != len(tokens) or action not in ("present", "cleanup")):
        raise ValueError("Invalid ACME order or challenge digests")
    tokens = sorted(tokens)
    name = "_acme-challenge." + intent["host"] + "."
    filename = country + ".acme-txt.json"
    confirmed_file = country + ".acme-txt-confirmed.json"
    identity = {"schema_version": 1, "provider": "yandex", "zone_id": api._zone_id,
                "node_id": intent["node_id"], "name": name,
                "order_id": order_id, "tokens": tokens}

    with w.locked(root) as directory:
        if directory is None:
            return report("WAIT_LOCK")
        pending = w.fenced(directory)
        journal = w.read_operation(directory)
        if not pending and journal is not None:
            raise w.WriterError("Operation journal without pending marker")
        receipt = read_receipt(directory, filename)
        confirmed = read_receipt(directory, confirmed_file)
        if confirmed is not None and (receipt is None or confirmed != identity):
            return report("BLOCKED")
        if receipt is None:
            if pending:
                return report("WAIT_PROVIDER")
            if action == "cleanup":
                return report("NO_OWNERSHIP")
            base = read_txt(api, name)
            try:
                owned = augmented(base, name, tokens)
            except ProviderError:
                return report("BLOCKED")
            receipt = dict(identity, base=base, owned=owned)
            save_receipt(directory, filename, receipt)
        else:
            if set(receipt) != set(identity) | {"base", "owned"} or any(
                    receipt.get(k) != val for k, val in identity.items()):
                return report("BLOCKED")
            base = receipt["base"]
            if base is not None:
                base = rrset(base, name)
            owned = rrset(receipt["owned"], name)
            if not equal(owned, augmented(base, name, tokens)):
                raise w.WriterError("Invalid ownership receipt")

        if action == "cleanup" and confirmed is None:
            # An unresolved present operation may still establish ownership.
            # Never initiate cleanup; preserve the retryable pending status.
            return report("WAIT_PROVIDER" if pending else "NO_OWNERSHIP")
        before, after = (base, owned) if action == "present" else (owned, base)
        context = dict(identity, kind="acme-txt", action=action,
                       before=canonical(before), after=canonical(after))

        def confirm_present():
            if action == "present" and confirmed is None:
                save_receipt(directory, confirmed_file, identity)

        def finish(attempted=False):
            if action == "cleanup":
                # Removing the confirmation first is fail-closed after a crash:
                # the remaining receipt cannot authorize deletion.
                os.unlink(confirmed_file, dir_fd=directory)
                os.fsync(directory)
                os.unlink(filename, dir_fd=directory)
                os.fsync(directory)
            return report("API_MATCHED", attempted)

        if pending:
            if (journal is None or set(journal) != set(context) | {"operation_id"}
                    or any(journal.get(k) != val for k, val in context.items())
                    or not isinstance(journal["operation_id"], str)
                    or not IDENT.fullmatch(journal["operation_id"])):
                return report("WAIT_PROVIDER")
            try:
                operation = api._get_operation(journal["operation_id"])
                if operation.get("id") != journal["operation_id"] or operation.get("done") is not True:
                    return report("WAIT_PROVIDER")
                if "error" in operation:
                    return report("PROVIDER_FAILED")
                if not isinstance(operation.get("response"), dict):
                    return report("WAIT_PROVIDER")
                if not equal(read_txt(api, name), after):
                    return report("WAIT_PROVIDER")
            except ProviderError:
                return report("WAIT_PROVIDER")
            confirm_present()
            w.clear(directory)
            return finish()

        current = read_txt(api, name)
        if equal(current, after):
            if action == "present" and confirmed is None:
                # A baseline receipt alone is not proof that we created TXT.
                return report("BLOCKED")
            return finish()
        if action == "present" and confirmed is not None:
            # Previously confirmed records disappearing is an external
            # change, not authorization for a second write on this order.
            return report("BLOCKED")
        if not equal(current, before):
            return report("BLOCKED")
        # Strict comparison on the provider side also protects the entire
        # old RRset from being silently replaced if another writer raced us.
        if len(json.dumps(dict(context, operation_id='x' * 128), sort_keys=True,
                          separators=(',', ':')).encode()) > 8192:
            return report('BLOCKED')
        w.arm(directory)
        try:
            operation = api._request(":updateRecordSets",
                                     {"deletions": [] if current is None else [current],
                                      "additions": [] if after is None else [after]})
            op_id = operation.get("id")
            if not isinstance(op_id, str) or not IDENT.fullmatch(op_id):
                return report("WAIT_PROVIDER", True)
            w.save_operation(directory, dict(context, operation_id=op_id))
            if operation.get("done") is not True:
                return report("WAIT_PROVIDER", True)
            if "error" in operation:
                return report("PROVIDER_FAILED", True)
            if not isinstance(operation.get("response"), dict) or not equal(read_txt(api, name), after):
                return report("WAIT_PROVIDER", True)
        except ProviderError:
            return report("WAIT_PROVIDER", True)
        confirm_present()
        w.clear(directory)
        return finish(True)


def verify_propagation(api, country, fleet_root, intent_root, order_id, tokens,
                       expected_ns, *, root=w.ROOT, query=v.dig, budget=180):
    """Read-only gate for one owned order; no CA request or publication.

    Use immediately before validation. The future ACME orchestrator must
    serialize the same order's lifecycle so cleanup cannot race CA validation.
    """
    intent = dns_plan.load_intent(country, fleet_root, intent_root)
    if (not isinstance(order_id, str) or not ORDER.fullmatch(order_id)
            or not isinstance(tokens, (list, tuple)) or not 1 <= len(tokens) <= 2
            or any(not isinstance(t, str) or not TOKEN.fullmatch(t) for t in tokens)
            or len(set(tokens)) != len(tokens)
            or type(budget) is not int or not 1 <= budget <= 180):
        raise ValueError("Invalid ACME order, challenge digests or budget")
    name = "_acme-challenge." + intent["host"] + "."
    tokens = sorted(tokens)
    expected = frozenset('"' + token + '"' for token in tokens)
    identity = {"schema_version": 1, "provider": "yandex", "zone_id": api._zone_id,
                "node_id": intent["node_id"], "name": name,
                "order_id": order_id, "tokens": tokens}
    checks = 0

    def result(status, verified=False):
        return dict(report(status), checks=checks,
                    authoritative_verified=verified, acme_txt_verified=verified)

    with w.locked(root) as directory:
        if directory is None:
            return result("WAIT_LOCK")
        if w.fenced(directory):
            return result("WAIT_PROVIDER")
        if w.read_operation(directory) is not None:
            raise w.WriterError("Operation journal without pending marker")
        receipt = read_receipt(directory, country + ".acme-txt.json")
        confirmed = read_receipt(directory, country + ".acme-txt-confirmed.json")
        if receipt is None or confirmed is None:
            return result("NO_OWNERSHIP")
        if confirmed != identity:
            return result("BLOCKED")
        if set(receipt) != set(identity) | {"base", "owned"} or any(
                receipt.get(key) != value for key, value in identity.items()):
            return result("BLOCKED")
        base = receipt["base"]
        if base is not None:
            base = rrset(base, name)
        owned = rrset(receipt["owned"], name)
        if not equal(owned, augmented(base, name, tokens)):
            raise w.WriterError("Invalid ownership receipt")
        deadline = time.monotonic() + budget

        def ask(server, qname, kind, recurse=False):
            nonlocal checks
            if time.monotonic() >= deadline:
                raise v.DNSWait("ACME verification deadline")
            checks += 1
            return query(server, qname, kind, recurse)

        try:
            if not equal(read_txt(api, name), owned):
                return result("BLOCKED")
            authoritative = v.discover_authority(expected_ns, ask)
            for server, recurse in [(ip, False) for ip in authoritative] + [
                    (ip, True) for ip in v.RESOLVERS]:
                reply = ask(server, name, "TXT", recurse)
                v.usable(reply, aa=not recurse, recursive=recurse)
                observed = v.values(reply.answer, name, "TXT")
                # Exact case-sensitive single-string TXT RDATA. Do not use
                # substring matching or merge multiple independent records.
                # Additional unrelated baseline values are permitted.
                if not expected.issubset(observed):
                    return result("WAIT_DNS")
            if time.monotonic() >= deadline:
                return result("WAIT_DNS")
            if not equal(read_txt(api, name), owned):
                return result("BLOCKED")
            return result("TXT_VERIFIED", True)
        except ProviderError:
            return result("WAIT_PROVIDER")
        except v.DNSWait:
            return result("WAIT_DNS")

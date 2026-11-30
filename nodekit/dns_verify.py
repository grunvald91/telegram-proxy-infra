"""Independent IPv4 DNS readiness check; not a DNSSEC validator.

Walk root -> .site -> reviewed mnebyvpn.site delegation, check each discovered
authoritative IPv4 endpoint, then independent recursive resolvers. No DNS
writes and no customer publication. A future runner must bound/retry WAIT_DNS.
"""
from dataclasses import dataclass
import re
import secrets
import subprocess
import time

import dns_plan

ROOTS = ("198.41.0.4", "192.5.5.241")
RESOLVERS = ("1.1.1.1", "8.8.8.8")
FQDN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+\Z")


class DNSWait(RuntimeError):
    pass


@dataclass(frozen=True)
class Reply:
    status: str
    flags: frozenset
    answer: tuple = ()
    authority: tuple = ()


def parse_dig(text):
    if len(text) > 65536:
        raise DNSWait("Oversized DNS response")
    statuses = re.findall(r"^;; ->>HEADER<<- .*?\bstatus: ([A-Z]+),", text, re.M)
    flags = re.findall(r"^;; flags: ([a-z ]*); QUERY: (\d+), ANSWER: (\d+), AUTHORITY: (\d+), ADDITIONAL: (\d+)", text, re.M)
    if len(statuses) != 1 or len(flags) != 1:
        raise DNSWait("Missing or ambiguous DNS header")
    sections = {"ANSWER": [], "AUTHORITY": []}
    current = None
    for line in text.splitlines():
        match = re.fullmatch(r";; (ANSWER|AUTHORITY) SECTION:", line)
        if match:
            current = match.group(1)
        elif not line.strip() or line.startswith(";"):
            continue
        elif current is not None:
            fields = line.split(None, 4)
            if len(fields) != 5 or fields[2] != "IN" or not fields[1].isdigit():
                raise DNSWait("Unexpected DNS record")
            value = fields[4].strip()
            sections[current].append((fields[0].lower(), fields[3],
                                      value if fields[3] == "TXT" else value.lower()))
        else:
            raise DNSWait("Unexpected DNS output")
    bits, questions, answers, authority, _ = flags[0]
    if int(questions) != 1 or int(answers) != len(sections["ANSWER"]) or int(authority) != len(sections["AUTHORITY"]):
        raise DNSWait("DNS section counts do not match response header")
    return Reply(statuses[0], frozenset(bits.split()),
                 tuple(sections["ANSWER"]), tuple(sections["AUTHORITY"]))


def dig(server, name, kind, recurse):
    dns_plan.ipv4(server)
    if not (FQDN.fullmatch(name) or
            name.startswith("*.") and FQDN.fullmatch(name[2:]) or
            kind == "TXT" and re.fullmatch(r"_acme-challenge\.[a-z]{2}\.mnebyvpn\.site\.", name)):
        raise DNSWait("Invalid query name")
    if kind not in ("NS", "A", "AAAA", "TXT"):
        raise DNSWait("Invalid query type")
    try:
        result = subprocess.run(
            ["/usr/bin/dig", "-r", "@" + server, name, kind,
             "+tcp", "+time=2", "+tries=1", "+noall", "+comments",
             "+answer", "+authority", "+recurse" if recurse else "+norecurse"],
            capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        raise DNSWait("DNS query unavailable") from None
    if result.returncode:
        raise DNSWait("DNS query failed")
    return parse_dig(result.stdout)


def usable(reply, *, aa=False, recursive=False):
    if (reply.status != "NOERROR" or "qr" not in reply.flags
            or "tc" in reply.flags or (aa and "aa" not in reply.flags)
            or (recursive and "ra" not in reply.flags)):
        raise DNSWait("Unexpected DNS response status or flags")


def values(rows, name, kind):
    if not rows or any(owner != name or typ != kind for owner, typ, _ in rows):
        raise DNSWait("Missing exact RRset or unexpected alias")
    return frozenset(value for _, _, value in rows)


def ns_values(rows, name):
    result = values(rows, name, "NS")
    if not 1 <= len(result) <= 12 or any(not FQDN.fullmatch(n) for n in result):
        raise DNSWait("Invalid nameserver set")
    return result


def discover_authority(expected_ns, ask):
    if (not isinstance(expected_ns, (list, tuple)) or not 1 <= len(expected_ns) <= 12
            or any(not isinstance(n, str) or not FQDN.fullmatch(n) for n in expected_ns)
            or len(set(expected_ns)) != len(expected_ns)):
        raise ValueError("Reviewed absolute nameserver list required")
    expected = frozenset(expected_ns)
    def referral(server, name):
        reply = ask(server, name, "NS")
        usable(reply)
        if reply.answer:
            raise DNSWait("Expected delegation referral, not an answer")
        return ns_values(reply.authority, name)

    def unanimous_sets(sets):
        if not sets or any(item != sets[0] for item in sets[1:]):
            raise DNSWait("Nameservers or resolvers disagree")
        return sets[0]

    def endpoints(names):
        ips = set()
        for name in sorted(names):
            addresses = []
            for server in RESOLVERS:
                reply = ask(server, name, "A", True)
                usable(reply, recursive=True)
                addresses.append(values(reply.answer, name, "A"))
            agreed = unanimous_sets(addresses)
            if not 1 <= len(agreed) <= 8:
                raise DNSWait("Unexpected nameserver address count")
            try:
                ips.update(dns_plan.ipv4(ip) for ip in agreed)
            except ValueError:
                raise DNSWait("Non-public nameserver address") from None
        if not 1 <= len(ips) <= 32:
            raise DNSWait("Unexpected authoritative endpoint count")
        return sorted(ips)

    zone = dns_plan.ZONE + "."
    parent = unanimous_sets([referral(root, "site.") for root in ROOTS])
    actual = unanimous_sets([referral(ip, zone) for ip in endpoints(parent)])
    if actual != expected:
        raise DNSWait("Delegation differs from reviewed nameservers")
    authoritative = endpoints(actual)
    for ip in authoritative:
        reply = ask(ip, zone, "NS")
        usable(reply, aa=True)
        if ns_values(reply.answer, zone) != actual:
            raise DNSWait("Child and parent nameserver sets differ")
    return authoritative


def verify(country, fleet_root, intent_root, expected_ns, *, query=dig,
           probe_label=None, budget=180):
    intent = dns_plan.load_intent(country, fleet_root, intent_root)
    label = probe_label if probe_label is not None else secrets.token_hex(6)
    if not isinstance(label, str) or not re.fullmatch(r"[a-z0-9]{12}", label):
        raise ValueError("Invalid synthetic wildcard label")
    deadline = time.monotonic() + budget
    checks = 0

    def ask(server, name, kind, recurse=False):
        nonlocal checks
        if time.monotonic() >= deadline:
            raise DNSWait("DNS verification deadline")
        checks += 1
        return query(server, name, kind, recurse)

    host = intent["host"] + "."
    desired = {host: intent["country_ipv4"], "*." + host: intent["personal_dot_ipv4"],
               label + "." + host: intent["personal_dot_ipv4"]}
    try:
        authoritative = discover_authority(expected_ns, ask)
        for ip, recursive in [(ip, False) for ip in authoritative] + [
                (ip, True) for ip in RESOLVERS]:
            for name, address in desired.items():
                # Literal wildcard is inspected at authoritative servers;
                # recursive coverage is proven with a synthetic hostname.
                if recursive and name.startswith("*."):
                    continue
                reply = ask(ip, name, "A", recursive)
                usable(reply, aa=not recursive, recursive=recursive)
                if values(reply.answer, name, "A") != frozenset([address]):
                    raise DNSWait("A record differs from approved intent")
                reply = ask(ip, name, "AAAA", recursive)
                usable(reply, aa=not recursive, recursive=recursive)
                if reply.answer:
                    raise DNSWait("Unexpected AAAA or alias")
        return {"status": "DNS_VERIFIED", "node_id": intent["node_id"],
                "checks": checks, "authoritative_ipv4_count": len(authoritative),
                "authoritative_verified": True, "published": False}
    except DNSWait:
        return {"status": "WAIT_DNS", "node_id": intent["node_id"],
                "checks": checks, "authoritative_verified": False, "published": False}

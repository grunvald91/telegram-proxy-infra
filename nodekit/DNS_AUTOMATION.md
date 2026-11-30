# DNS automation: first implementation stage

This is an offline planning contract, not a DNS provider integration. No live
DNS mutations are performed; no secrets, provider calls, ACME orders, or
production workflow changes are included. Existing FI/DE/RU inventory is
unchanged. The planner reuses fleet_plan.inventory without expanding its
privileges or assuming the SSH IPv4 equals a service endpoint.

The reviewed intent file nodekit/dns-intent/<cc>.json must explicitly bind
schema_version=1, node_id, uppercase country_code, zone=mnebyvpn.site,
country_ipv4, personal_dot_ipv4, integer ttl (60..3600) and
dns_planning_allowed=true. A real intent is deliberately not committed here.
The example fixture in test_dns_plan.py is synthetic and never contacts DNS.

The snapshot JSON contains zone and names; names must contain exactly the
country hostname and its wildcard. Each value is the full list of exact-name
RRsets (type, values, ttl, proxied), an empty list only when absence has
actually been observed by the provider. Provider adapters must normalize
names and complete pagination before creating this snapshot. Do not use a
recursive DNS lookup as proof of an absent exact RRset.

Run:
```sh
python3 nodekit/dns_plan.py --country nl --snapshot /path/to/snapshot.json
python3 -m unittest discover -s nodekit/tests -p test_dns_plan.py -v
```

Output: CREATE candidates only for absent A records, NOOP for matching
DNS-only A records (existing TTL left alone), BLOCK for incompatible records
or addresses. Any conflict blocks all creates; invalid input exits nonzero.
Provider_verified, applied and published always remain false. No AAAA, TXT,
MX, NS, root or unrelated records are created, replaced or deleted. A future
adapter must verify authoritative answers and ancestor delegation, effective
wildcard coverage and explicit descendant overrides; the plan is not a
proof of those properties.

Next stages: provider adapter with conditional/serialized mutations and
authoritative verification; DNS-01 exact TXT lifecycle and renew; integrate
after inventory admission and before certificate/bootstrap gates. Selection
and one-time authorization of the DNS provider remain prerequisites.

## Candidate API adapter (stage 2)

Yandex Cloud DNS is a candidate, not an approved migration. Its documented
[UpdateRecordSets](https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets)
rejects an addition of an existing name/type. The adapter intentionally uses
that method with additions only, never UpsertRecordSets. It verifies zone ID,
public-only suffix, complete paginated [ListRecordSets](https://yandex.cloud/en/docs/dns/api-ref/DnsZone/listRecordSets),
replans from approved inventory immediately before a write, and reads back
provider data after a completed operation. Existing descendants require
review; this conservative initial implementation does not yet coexist with
ACME challenge descendants. No automatic deletes or retry after ambiguous
write; pending/unknown operations return WAIT_PROVIDER.

There is no CLI or deployed caller. Before any live integration the selected
provider and zone must be approved, a limited IAM credential provisioned
centrally, and a zone-wide exclusive writer lock plus persistent operation
reconciliation implemented. No manual/other writer may bypass the lock.
Provider readback/API_MATCHED is **not** an authoritative DNS proof. Next
implement verification of actual delegation, all authoritative NS,
wildcard A, independent resolvers, then DNS-01 TXT and renewal. Do not
open publication or wire this into the existing Fleet workflow beforehand.
No production DNS record or NS delegation was changed by this PR.

## Stage 3: serialized writer and independent propagation proof

The public adapter method now uses dns_writer.guarded_add. All future
production callers must share the same pre-created private directory on
RU188 (default /root/mnebyvpn-controller/dns-writer); no alternate production
writer, directory, or manual DNS mutation may bypass this contract. A
nonblocking zone-wide flock prevents concurrent writes even for different
countries. A fsynced pending marker is created immediately before the API
mutation and survives interruption. Only a completed API response followed
by matching readback clears it automatically. WAIT_PROVIDER with a marker
does not perform another write, even if a subsequent snapshot might match.
Explicit terminal-operation reconciliation and auditable recovery are still
required; never remove the marker blindly. File-lock coordination is local
to the shared controller filesystem, not distributed across arbitrary runners.

dns_verify.verify accepts the reviewed absolute nameserver list and the
existing approved inventory/intent. It uses dig over IPv4 TCP, checks
referrals from two root server addresses, all discovered IPv4 .site
authoritative endpoints, exact parent/child delegation agreement, literal
wildcard and random synthetic hostname at every discovered zone-authority
IPv4 address, and recursive A/AAAA answers from two independent resolvers.
It requires exact A answers, no alias, no unexpected AAAA, and appropriate
authoritative/recursive response flags. Disagreement, timeout or invalid
reply gives WAIT_DNS; DNS_VERIFIED does not enable publication. Requires
/usr/bin/dig on the future verification host. The code is not a DNSSEC
validator, does not check IPv6-only endpoints, and does not establish
reachability from every client network. The production orchestrator must
persist WAIT_DNS and retry with bounded backoff, and independently validate
DNSSEC/DS if enabled. No network calls were added to CI; tests use synthetic
provider and DNS responses, not live domains.

Next: terminal provider-operation journal/recovery, approved provider and
credentials, ACME TXT challenge lifecycle under the same zone lock, renewal
and end-to-end integration. No live DNS change or new workflow activation.

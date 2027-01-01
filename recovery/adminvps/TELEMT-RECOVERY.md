# Telegram Proxy replacement (not yet customer-ready)

The trusted release pin is Telemt 3.5.17. The nodekit stage installs an inert
candidate (TCP 127.0.0.1:9447; API disabled; empty user map; no systemd install).
The historic FI loopback workflow found the release rejects an empty user map.
The new protected `telemt-smoke` phase tests a **new reviewed node only**, with
a runner-independent verification of the official release archive and executable
SHA256, and a disposable config containing a newly generated disabled synthetic
entry. The real stage remains unchanged. It checks the new node's address and
testing state, launches an unprivileged transient systemd service for at most 65
seconds, verifies TCP loopback and PID, stops the exact owned unit, verifies
ports are gone, then removes its private temporary files. No synthetic token or
journal is exported. No old host is contacted.

This phase is not a test of customer protocol traffic: it proves only a bounded
startup on loopback. Offline PR tests mock host commands; no live execution has
occurred. Before real activation, the separate private admin API transport,
entitlement lifecycle/expiry and revocation, public TLS endpoint and route,
and new-node external synthetic-client tests must be independently verified.
Do not reuse a compromised host's secrets, configuration or access map.

The isolated controller synthetic exercise is implemented separately in
`controller_telemt_canary.mjs` against the existing pinned app
`packages/web/src/telegram-proxy-provisioning.ts` TelemtAdministrator ABI.
It refuses a pre-existing random identity, verifies exact expiry and runtime
activation, and always attempts and confirms revocation after any creation
attempt, including a timeout. Its output never includes credentials.
The upstream 3.5.17 Config Params reference confirms the administrative API
requires a loopback listener, exact Authorization header, and read_only=false
for this mutation test. Still pending: a fresh writable private config and
transport in a separate bounded canary unit; no public activation.

The protected manual `telemt-api-canary` phase now wires that exercise to the exact pinned app
transport and admin client. A dedicated new-node transient systemd unit receives the fresh
auth token via SSH stdin; its root-only source config is passed by LoadCredential to
DynamicUser and copied to its writable RuntimeDirectory (not the real stage). Both
proxy TCP 9447 and authenticated API TCP 9096 must be owned by that PID and loopback-only.
The runner exposes only a mode-0600 UNIX forward to loopback API, checks wrong auth is
rejected, exercises create/expiry/revoke, and confirms unit and listeners removed.
No real customer, public endpoint, runtime config or user secret is exported.
The offline integration test runs the actual pinned app client and UDS transport against
a synthetic HTTP fixture; live Telemt is not yet executed.

### Private persistent mirror and cutover boundary

App PR #310 migration 0172 mirrors the canonical *already issued*, active and
paid `dns_mtproxy_bonus_credentials` onto a reviewed replacement node with a
separate claim/ACK ledger. It decrypts the existing AES-GCM ciphertext only in
the protected controller worker, retains the same username, 16-byte secret,
FakeTLS domain and expiry, confirms the Telemt API operation, and rechecks
billing before acknowledging. A failed/stale grant is disabled. It never
updates the canonical credential or publication state or issues a new link.
The approved release is private-only, signed and bound to the new node and
its independently pinned SSH endpoint. The private candidate bundle includes
the exact dormant service: DynamicUser, persistent access map preserved on
restart, loopback-only proxy/API, dedicated fresh admin token and strict
preflight. The bundle includes no binary, auth token, user map, or secret:
the verified Telemt 3.5.17 stage is copied and protected installation occurs
only after independent review on a new node.

**Existing numeric-IP links cannot transfer transparently.** Trusted pinned app
source `packages/web/src/telegram-proxy-bonus.ts` has an owner-only route
hard-coded to the legacy direct address (89.125.90.101:9446). Generic
two-route URLs also encode specific endpoints. Preserving the credential and
FakeTLS domain is not sufficient if that IP is withdrawn. At separately
approved cutover, retain the old address/forwarding until migration, if
possible, or reissue endpoint-specific URLs from the authenticated cabinet;
do not silently change or announce existing links before external Telegram
client and revoke tests. Future links should use a stable reviewed DNS
hostname for each direct/relay route; the generic existing parser/link builder
already permits DNS host values in the `server` field, while the existing
owner-only parser deliberately rejects other hosts and should stay unchanged
until a separate reviewed route publication change. A stable DNS hostname
allows a later address change without regenerating customer secrets, subject
to TTL, client lookup and actual Telegram protocol verification. No existing
endpoint, cabinet link, DNS record, VPS or customer has been changed here.

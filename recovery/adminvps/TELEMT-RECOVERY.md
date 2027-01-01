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

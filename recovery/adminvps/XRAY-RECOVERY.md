# Private replacement Xray WebSocket and REALITY

The reviewed Nodekit stage creates a fresh node-only X25519 keypair and
short ID using the pinned Xray binary; existing host credentials/config are
never retrieved. The separate private runtime verifies an independently
signed release bound to the exact enrolled node, private stage material
digest, keypair, port/path, binary hash and controller key. It renders
WebSocket `127.0.0.1:18946` using the existing `/mnebyvpn-vpn/ws` path and
REALITY `127.0.0.1:2054`, never the staged template's public bind. Both use the
same signed entitlement-scoped credential set. Reserved/local destination
routing is denied at Xray level; independent network egress enforcement
and externally verified front-end ingress remain required before public use.

App PR #310 migration 0173 provides a disabled-by-default node/release-scoped
snapshot of current active paid VPN and verified canonical trial grants.
A distinct protected controller seed derives stable per-node UUIDv4 values;
the snapshot is signed by the enrolled controller, expires in 90 seconds,
is never exported or logged to GitHub, and has a monotonic durable highwater
on the new node. The supervisor stops Xray at expired, revoked or invalid
membership, never falls back to a prior active config, and does not restart
the child merely for renewal or snapshot timestamp changes. Source-only
`xray-candidate` creates the inactive unit and hashed bundle, no SSH.

The old trusted agent historically generates legacy UUIDs on its own host
in its private state file; app provisioning_state records revision but not
the UUID. No authorized protected archive has been confirmed. Therefore
we cannot promise previously exported standalone vless:// URLs with that
UUID will work on a new node. Existing authenticated subscription bearer
URLs can remain while new scoped profiles are published after reviewed
endpoint/certificate/receipt and external synthetic HTTPS/WS/REALITY and
expiry/revocation tests. Neither legacy app subscription output nor public
DNS/endpoint settings are modified by this candidate. The existing
`cdn.servgo.ru:8443` WebSocket endpoint must be preserved or cut over
explicitly; no live change in this PR.

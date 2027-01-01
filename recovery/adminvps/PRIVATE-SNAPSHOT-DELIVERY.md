# Independent private controller workers and snapshot delivery

The source-only `snapshot-candidate` artifact contains the new-node bounded
forced-SSH handler and exact dependencies, with manifest hashes. After a
separately reviewed installation on a fresh node, approve a dedicated
Ed25519 SSH key in `targets/<node>.snapshot-delivery.json`: exact fields
`schemaVersion:1, nodeId, stageHostname, sshPublic, sshSha256,
allowedKinds:["dns","xray"], approvedForPrivateSnapshotDelivery:true,
subscriberPublicationAllowed:false`. It must differ from controller and
node signers, enrollment, synthetic AWG and production AWG transport keys.
The node verifies local durable target/trust before adding the restricted
forced command; no shell, user data output, public listener or credential
publication. Stage/check requires explicit environment gate
`MNEBYVPN_REPLACEMENT_SNAPSHOT_DELIVERY=enabled`. The bundle is source-only;
a reviewed install remains required before invoking the handler.

Each incoming private DNS or Xray snapshot is limited to one frame, exact
node/kind/private-release pin and controller signature; the independently
signed local gate, expiry and durable monotonic highwater are checked before
atomic persistence. The node signs a receipt binding kind, release, revision
and exact snapshot transcript hash. Unknown/invalid/stale snapshots are
rejected, without logging labels or UUIDs. The app validates the reviewed
SSH key and existing host fingerprint before transporting the frame, and
validates the returned node receipt. No raw snapshot belongs in GitHub
artifacts/logs or backup manifest.

App PR #310 adds an explicit service entrypoint
`apps/service/src/replacement-private-worker.ts` with distinct modes
`awg`, `dns`, `xray`, `meter`, `telemt`. Each is a separate process and
dedicated PostgreSQL role, configured only through a protected root-only
file and private DATABASE_URL, with production + explicit worker gate
`MNEBYVPN_PRIVATE_REPLACEMENT_WORKER=enabled`. No automatic service enable.
DNS/Xray refresh every 20 seconds against the 90-second snapshot validity;
AWG reconciles current eligible entitlements/renewals/revocations every
five seconds; Telemt mirrors existing canonical paid credentials every
15 seconds; meter accepts bounded private Unix frames only. Exact release
signing and reviewed runtime/pool gates precede live startup. The existing
separate legacy workers are unchanged. Future installation must provide
the observed protected private SSH forwarding for DNS meter and Telemt,
their independent dedicated/isolated identities and socket ownership,
fresh certs, actual DB roles and source release pins.

### Dedicated forwarding plans

`replacement_private_forwarding_bundle.py` creates a source-only runtime
bundle and can render client unit/server configuration from a separately
signed, short-lived forwarding review. The review binds node, service kind,
exact new SSH IPv4/hostname/host-key digest, dedicated forwarding-only
user/key, local Unix socket, exact remote loopback port and the already
signed DNS/Telemt transport descriptor digest. It explicitly denies
subscriber publication; old VPS addresses and root SSH identities are not
accepted. DNS uses a per-node reviewed controller loopback port 19096–19159
bridged to the protected controller Unix meter socket; Telemt uses the
foreign node's authenticated 127.0.0.1:9096 API. The signed meter request or
fresh Telemt API Authorization token is still independently required.

Use a distinct non-login user for each direction/node, root-owned
authorized_keys and the exact generated sshd Match block: local forwarding
only, PermitOpen exact 127.0.0.1 port, no remote/streamlocal forwarding,
no agent, no tty, MaxSessions 0, no shell. Verify effective sshd settings
and syntax on the approved fresh host before any reload. Client uses pinned
known_hosts, a distinct protected SSH key, one mode-0600 Unix socket,
ExitOnForwardFailure, no shell and no default SSH config. The live client
and controller loopback bridge require explicit environment gate and stop
when signed forwarding review expires. The bridge is bounded to one signed
meter frame and never exposes a public port. The source bundle contains no
private key or auth token. No user, sshd, socket or tunnel has been created
here; these plans are independently deployable after new-node approval.

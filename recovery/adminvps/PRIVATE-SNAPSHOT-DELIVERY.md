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

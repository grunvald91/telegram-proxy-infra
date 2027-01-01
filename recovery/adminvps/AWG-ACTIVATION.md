# Replacement AWG: from new VPS to signed peerless runtime
## Manual protected workflow, no subscriber publication

Only the reviewed GitHub main source can run `adminvps-clean-replacement.yml` on a separately approved **new** target. This is not a test of the original FI217/DE89/RU188. None of these phases has been run on a newly acquired host yet. Continue using the existing public enrollment process and separately verify blank-host E2E before switching production clients.

1. With target JSON, verified provider host fingerprint, protected environment `adminvps-clean-recovery`, and matching **new** bootstrap SSH key/known_hosts, dispatch `stage`. Download the one-day `replacement-public-<node>-stage` artifact (public DER SPKI and SHA256, hashes of the AWG binaries built on the Actions runner from pinned upstream). Independently compare public identity on the provider console and keep the reviewed build hashes. Never use old foreign VPS disk files.
2. Create the public trust record; dispatch `enrollment` which installs and checks public trust, exact inactive replacement systemd templates, and the isolated reviewed runtime source bundle. Independently approve the DB inventory row, then perform the trusted-controller-local enrollment described in [CONTROLLER-ENROLLMENT.md](CONTROLLER-ENROLLMENT.md). The row must now be `enrolled`, not just `approved`; still no clients.
3. Dispatch `material`. The workflow only checks already installed source and units, exports public staged material from that same independently pinned new host, and verifies the actual node attestation before offering the one-day artifact. Inspect node ID, endpoint, pool uniqueness, actual egress interface, config and server-public-key hashes and verify AWG binary hashes against step 1. The SHA in the material artifact is independently reviewed; do not let an untrusted host tell the controller what it may sign.
4. On the trusted controller (new clean app release as in enrollment docs), prepare root-owned mode 0600 configuration with these exact fields: `target`, `trust`, `nodeSpkiFile` (new public DER SPKI), `materialFile` (verified public package from phase material), `reviewedMaterialSha256` (independently approved hash from step 3), `reviewedBinaryHashes` (object from step 1's runner build artifact), `controllerSigningKeyFile`, `outputFile` (new root-only file, no preexisting file), `applicationRelease`, `applicationCommit`. Run:
   ```sh
   MNEBYVPN_ENV=production MNEBYVPN_REPLACEMENT_AWG_APPROVAL=enabled \
     node /opt/recovery/controller_awg_approval.mjs /root/mnebyvpn-controller/replacement-awg-approval.json
   ```
   `DATABASE_URL` is supplied privately using an inventory **SELECT-only** DB role. The controller verifies actual node signature, reviewed public identity/digest and independent runner build pins, then confirms the exact enrolled DB inventory row. It writes only the signed approval file; no DB state changes. Private key and DB credentials never leave the trusted controller.
5. Supply that signed approval JSON (not private key, raw VPN config or customer data) as environment secret `RECOVERY_AWG_RUNTIME_APPROVAL`. Dispatch `activation` on main for exactly the reviewed new node. The workflow checks installed GitHub source and systemd templates again, does signed plan then activation. The node independently checks signature and actual identities. Only AWG/watchdog/egress are started, with peerless local proof, and enabled after proof. Failure rolls back network before restoring backed-up staged manifests. Remove the approval input and bootstrap SSH credential when no further approved staging work needs them. Never dispatch on two targets using the same credentials; independent fingerprints reject mismatches.
6. No external E2E or customer release is implied. Controller per-node grant delivery and IPAM, fresh approved test client, actual external AWG handshake/HTTPS/revoke, Smart DNS and Telegram Proxy acceptance are still separate. Preserve account IDs, subscription URLs and expiry; don't switch DNS/publication without their successful checks.

A partially interrupted activation after power loss is not an automatic retry: inspect the protected `replacement-awg-backup`, ownership marker, active units and firewall. The signed approval and manifest identity must remain exact. If uncertain, keep subscriber publication disabled.

## Restricted synthetic delivery after activation

Only after the signed peerless local AWG proof, prepare a **new dedicated** Ed25519 delivery SSH key (different from bootstrap, enrollment and controller signing key). Generate a disposable X25519/AWG test client and new UUID; reserve .253 in the approved /24 for this proof (never assign a paying customer). Review `targets/<node>.awg-delivery.json` exactly: `schema_version:1`, `node_id`, `stage_hostname`, `delivery_ssh_public` (plain ssh-ed25519 public line, without options/comment), `delivery_ssh_sha256` (hash of SSH key blob), `synthetic_entitlement_id` (new canonical UUID not present in billing), `synthetic_peer_sha256` (hash of raw 32-byte client public key), `approved_for_synthetic_delivery:true`, `subscriber_publication_allowed:false`. No private key in this JSON.

Dispatch `delivery` on the same protected workflow after activation. The installed runtime bundle is rechecked read-only; node's active signed AWG/watchdog/egress and exact guard are checked before the separate public key is added to restricted authorized_keys. Its forced command accepts exactly one bounded JSON frame, uses the existing signed apply/receipt path, limits the address to .253, peer and UUID to reviewed synthetic values, and expiry to at most 5 min. Other user leases and arbitrary commands are refused even if signed.

On the trusted controller prepare root-only dedicated config with exactly `target`, `trust`, `delivery` (reviewed objects), `nodeSpkiFile`, `knownHostsFile` (same independently verified host alias/key as enrollment), `sshIdentityFile` (new dedicated delivery key), `controllerSigningKeyFile`, `clientPublicKey` (canonical base64), `applicationRelease`, `applicationCommit`. Provide a SELECT-only DB role: tool denies existing billing entitlement IDs and requires exact enrolled identity. Run a fresh revision (initial grant 1, revoke 2):

```sh
MNEBYVPN_ENV=production MNEBYVPN_REPLACEMENT_AWG_CANARY=enabled \
  node /opt/recovery/controller_awg_canary.mjs /root/mnebyvpn-controller/replacement-canary.json grant 1
# Perform actual external AWG handshake + HTTPS with the isolated disposable client.
MNEBYVPN_ENV=production MNEBYVPN_REPLACEMENT_AWG_CANARY=enabled \
  node /opt/recovery/controller_awg_canary.mjs /root/mnebyvpn-controller/replacement-canary.json revoke 2
```

Tool sends a 120-second grant and checks the real node's signed receipt before reporting success, no customer DB/outbox writes. Test client must receive its profile securely from separately reviewed fresh node material; verify real dataplane and revocation externally. Do not use this command/record as a customer delivery worker: the pinned application has FI217-only allocator, outbox claim, device queue & subscription mapping. Those need a separately reviewed per-node application/IPAM change and customer release E2E. The legacy code is untouched.

### Distinct customer transport contract (not run)

The protected manual customer-delivery-stage phase installs only a separate
forced SSH command after the existing signed runtime and synthetic delivery
binding, verified egress, independently reviewed external E2E proof digest, and
a distinct controller-signed customer-delivery approval. The approval domain
and additional per-command frame match draft application PR #310. The
production SSH key must differ from enrollment, synthetic, node and controller
keys; rejected release or frame drift cannot reach the local signed peer
ledger. The handler refuses the synthetic UUID, peer key and reserved .253.
The existing controller signature and runtime lease/expiry watchdog still
revalidate the command. A local root-only disable marker blocks new grants
while allowing authenticated revokes. Signed receipt and node identity are
checked; customer publication remains false. No actual customer transport,
release signing, VPS change, or new-host external client has been executed.

### Independent external client and proof contract

The separately authorized synthetic SSH handler now accepts an exact fresh
controller-signed profile request bound to the reviewed synthetic UUID and
client public-key digest. It rechecks active runtime/egress and signed
approval, returns only the fixed synthetic address, public server key,
shared header protection key and signed approval digest over that restricted
SSH channel. The header key is a runtime secret: the controller CLI
`profile 1 /root/private-new-node/profile.json` writes it once with mode
0600 in a protected directory; never print, upload to GitHub or reuse it
outside the reviewed new node. Controller `grant 1 <protected-file>` and
`revoke 2 <protected-file>` optionally retain the signed command and matching
receipt only in protected local test files. No server private key is exported.

`replacement_awg_external_client.py` verifies the signed profile, controller
approval and independently pinned node keys, derives and checks the exact
synthetic client public key, and renders a fixed disposable interface
`awgreplcanary0` with only two /32 routes (gateway and independent HTTPS
echo), no default route. The explicit `probe` mode is for a disposable
external runner only: require the exact new stage hostname DNS resolution,
pinned AWG binaries, fresh handshake, bidirectional encrypted bytes, ping,
TLS-verified HTTPS and precisely the reviewed new egress IP. It removes
the disposable interface in a finally block and signs the probe result
with a distinct protected runner key. No probing is performed in PR CI.
Always issue signed revoke in a finally/cleanup step after the test attempt.

`verify_replacement_awg_external_proof.py` re-verifies both signed lease
commands and node receipts, exact synthetic successor revoke, signed
independent runner probe, time within the lease, approved runtime, peer
and public endpoint, and generates the proof digest without any DB write.
Independent operator review and explicit pool admission are still required;
do not fabricate this digest or promote a public endpoint solely from an
offline test. No actual new VPS, probe, grant or revoke has been performed
here. This direct stage proof is not a test of the future Russian/Belarus
relay ingress; that needs a separate reviewed route proof.

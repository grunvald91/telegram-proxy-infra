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

## Stage 4: recover known asynchronous operations

The pending fence still exists before any POST. If the provider returns a
valid operation ID, a separate mode-0600 journal is created and fsynced
under the same zone-wide lock. It binds that ID to provider, zone ID,
country, node identity and the exact approved desired RRsets. No secrets
or raw provider errors are stored. Reentry uses the same add_from_inventory
method, but with a pending journal it executes only GET/readback calls:
[Yandex Operation.Get](https://yandex.cloud/en/docs/dns/api-ref/Operation/get)
and the existing validated zone snapshot. A pending or unavailable operation
returns WAIT_PROVIDER; a terminal success must have the same operation ID,
unchanged approved desired records and matching provider readback before
the fence is cleared. It does not establish authoritative propagation.
A terminal error returns PROVIDER_FAILED and retains the fence; conflicting
or changed inventory also stops. A crash before the operation ID is durably
recorded, a lost POST response, or a corrupt journal requires separately
reviewed reconciliation; a matching DNS snapshot alone cannot establish
that an unknown operation has stopped. There is deliberately no automatic
POST retry or timeout-based fence release. Future orchestration should
schedule bounded read-only rechecks and surface unresolved cases to the
owner. No production caller, scheduler, DNS changes or credential setup is
introduced by this PR. The next stage is ACME TXT challenge lifecycle.

## Stage 5: ACME TXT ownership and lifecycle

dns_acme_txt.change is a controller-only library entry, not an installed
ACME hook. It derives _acme-challenge.<cc>.mnebyvpn.site from approved
inventory and accepts one or two 43-character DNS-01 digests from one
trusted order. It uses the existing zone-wide lock and persistent operation
fence, and saves a private receipt containing the baseline and augmented
RRset before mutation. It never claims ownership of a preexisting digest.
Only the same order can resume or clean up. It preserves baseline values,
TTL and description, restores the exact baseline during cleanup, and
refuses to overwrite concurrent changes. The provider strict UpdateRecordSets
method compares the old RRset and adds the new one in the same request.
Provider errors or unknown operations retain the fence. A pending operation
with a recorded ID is polled on reentry and requires exact readback.
The A-record snapshot permits only the exact regional ACME TXT descendant.

This implementation is deliberately conservative: one active order per
country, one or two digests submitted together (not sequential hooks),
no automatic cleanup if the RRset was externally modified, no automatic
release of unknown operations, and bounded receipt/journal sizes.
The controller must keep order identity stable and must never call cleanup
before ACME has completed or abandoned that order. Actual TXT presentation
format normalization and strict API behavior must be validated in an
approved isolated provider test. API_MATCHED does not prove TXT propagation.
Next implement authoritative exact TXT verification, connect ACME staging
and renewal hooks, and exercise issuance/cleanup on an approved test zone.
No certificate issuance, credentials, DNS mutation, NS migration, or
production workflow changes are performed by this PR.

## Stage 6: independent ACME TXT propagation gate

dns_acme_txt.verify_propagation validates the approved regional inventory,
the current order receipt and provider RRset under the shared writer lock.
It uses the same delegation discovery as the A-record readiness check,
then requires both expected DNS-01 digests (or one for a single challenge)
at all discovered authoritative IPv4 endpoints and both recursive resolvers.
TXT is case-sensitive; exact quoted single-string RDATA is required, not
substring matches, aliases, partial values or separate TXT fragments.
Additional unrelated TXT values are allowed. The provider snapshot is
rechecked before the function returns TXT_VERIFIED. Uncertain DNS or
provider status returns WAIT_DNS/WAIT_PROVIDER without a CA request.
The proof is read-only and does not publish subscribers.

The future trusted ACME orchestrator must hold a per-order lifecycle guard
through validation, recheck this gate immediately before contacting the CA,
and persist the same order across bounded retries. No live ACME client,
staging issuance, automatic renew or provider authorization is introduced
here. The tests use mocked DNS/provider responses; the existing full
delegation fixture continues to cover shared discovery. DNSSEC and
IPv6-only nameserver endpoints remain outside the current verification
scope. Next: connect ACME order lifecycle, staging issuance and renewal
without placing the DNS API token on the VPS.

## Cross-stage review: fail-closed corrections before certificate integration

- A saved baseline/intent receipt alone is not proof of an owned TXT write.
  A separate private confirmation is durably saved only after successful
  identified provider operation and matching readback, before clearing the
  pending fence. Proof and cleanup require that confirmation. External
  removal of a confirmed challenge does not permit automatic recreation.
  A crash leaving incomplete ownership files remains blocked or requires
  reviewed recovery; do not treat a matching snapshot as ownership.
- Require valid operation IDs for A and TXT mutations, even for an
  immediately successful response. Disable implicit environment HTTP
  proxies for the default token-bearing provider client.
- Verify dig header section counts against parsed records; reject
  incomplete answers instead of treating absent parsed records as NODATA.
- Reject duplicate inventory JSON fields, boolean/float schema versions,
  noninteger listeners and multicast SSH addresses.
- Official Yandex API docs confirm strict old TTL/value/description checks
  and operation-status semantics. TXT provider representation and behavior
  still require a real isolated validation. No DNS provider was selected
  for production, no credentials or deployment changes were made. Live
  ACME orchestration, renewal, actual issuance, independent external tests
  and the final main integration are not complete.

## Stage 7: resumable wildcard ACME staging issuance

acme_issuance.run_step binds the approved country/node, staging account,
provider zone and exact CSR SHA-256 to a durable private per-country
journal. It creates at most one known CA order per journal. The order
creation fence is persisted before newOrder, so a lost response does not
create a second order. An unknown order ID requires reviewed recovery.
The caller supplies the same CSR on each invocation; only the CSR and
public certificate cross the future controller/VPS boundary, not the
VPS certificate private key. The lifecycle lock spans TXT proof and
challenge submission, and is distinct from the DNS writer lock.

For pending authorization the controller presents the digests together,
requires independently verified propagation, and answers the exact
challenge. It polls the same order, finalizes only after the CA reports
all authorizations valid, and obtains the staging certificate before
cleaning its TXT ownership. An invalid authorization is not enough to
delete TXT until the order is terminal. A cleanup conflict never reports
certificate readiness. Reentry with a changed CSR/account fails closed.
The staging driver uses the python-acme ClientV2 library and an already
registered staging account. Its CA resource URLs are constrained to the
Let's Encrypt staging host. Candidate CSR and certificate checks use
cryptography for signature, exact SANs, key correspondence and validity;
the minimum remaining life is reused from tls_stage.py. Staging chain
trust is deliberately not asserted. The legacy HTTP-01 flow is unchanged.

This is library code and mocked integration tests, not an installed
service. The controller still needs an approved provider, pre-created
private order directories, registered staging account and trusted
network client, verified pinned distro acme/cryptography dependencies,
VPS-local CSR generation and authenticated CSR exchange, real staging
E2E, scheduler/retry policies, renewal journal retirement, and a separate
production chain validation + atomic deploy gate. Never install a staging
certificate on a public service. The production CA is not enabled here.
Refs: https://letsencrypt.org/docs/staging-environment/ and
https://acme-python.readthedocs.io/en/stable/api/client.html .

## Stage 8: VPS-local private key and CSR

acme_local_csr.py runs on the target VPS under root using the existing
reviewed Nodekit spec and matching inactive testing manifest. It generates
an ECDSA P-256 key and signed CSR for exactly <cc>.mnebyvpn.site and
*.<cc>.mnebyvpn.site, using the distro OpenSSL binary. The candidate is
committed as a new private directory with atomic no-replace semantics and
fsync. Reentry verifies key correspondence, signature, subject, SAN and
manifest digests and returns the same CSR. An incomplete or conflicting
candidate is never overwritten. The CLI outputs only the public CSR and
identity/fingerprints, not private key material. There is no dependency
on working public DNS for local generation.

Example on an already approved, unpublished node, with its root-owned
private spec file (not executed automatically):
```sh
/usr/bin/python3 /opt/mnebyvpn-nodekit/acme_local_csr.py --spec /root/nodekit-spec.json
```

The future controller must authenticate the receipt using the existing
pinned SSH/Nodekit identity and verify that the returned public CSR and
fingerprint match its reviewed spec before run_step. No private key,
provider token or CA account key is transferred to the opposite side.
The existing HTTP-01 flow, live TLS paths and listeners remain unchanged.
The tests generate real throwaway local OpenSSL keys/CSRs without network
access. This is the initial candidate only: authenticated remote exchange,
production certificate verification/atomic activation, rotation/renewal
journal retirement and a real isolated end-to-end issuance remain pending.

## Stage 9: authenticated public CSR and staging certificate exchange

acme_exchange.collect and deliver use the reviewed fleet inventory, the
existing RU188-only host-key registry, strict Ed25519 SSH host-key checking
and a private key credential already approved for the VPS. No keyscan,
password fallback, arbitrary shell command, destination path or forwarded
agent is accepted. The controller must have a separately approved Nodekit
identity public SPKI hash. The existing node identity signs a domain-separated
digest of the exact request and receipt, including a fresh controller nonce.
The controller checks the public SPKI hash and signature before accepting
either receipt. This is separate from SSH host authentication. The SSH
registry may have originated from TOFU; independent identity approval is
therefore mandatory for this exchange.

The VPS reuses the local CSR generator, matching its reviewed staged
specification. The controller verifies the public CSR signature, exact SANs,
P-256 public key and fingerprints. Certificate delivery accepts only a
completed staging issuance result; the VPS checks the same CSR digest,
SANs, certificate key and validity again, then atomically stores only
public PEM and a receipt in acme-staging-certificate. The private key
remains in acme-local-candidate. Existing different candidates are refused.
No staging trust or production CA trust is asserted, and active TLS paths,
listeners and subscriber state are untouched.

This module is not installed or invoked on production hosts. A future
approved deployment must install its fixed root-controlled remote code
and dependencies, provision restricted SSH credentials and independently
reviewed node identity pins, connect collect/run_step/deliver to the
scheduler, and perform real pinned SSH and staging CA end-to-end testing.
The offline tests use real OpenSSL CSR/Ed25519 signatures and locally
generated certificate candidates, with the SSH transport replaced by a
local fixture. Renewal and production trust/atomic activation remain open.

## Stage 10: persistent staging issuance/renewal coordinator

acme_renewal.tick is the single controller entry for new managed regional
staging issuances. It uses the approved fleet identity and DNS intent,
pinned SSH exchange and registered staging CA. One private regional
lifecycle lock serializes the whole collect/issue/deliver step. The
journal persists a generation ID and retry time before external calls;
each generation has its own existing ACME order journal. The same CSR
and local private key are reused, and the original certificate remains
untouched in an immutable per-generation candidate directory on the VPS.
Only after a signed, verified delivery receipt does the coordinator
advance the previous certificate metadata and next renewal time.

The due date is the certificate notAfter minus one third of the actual
lifetime, capped at 30 days of advance notice. Retryable incomplete work
is scheduled no earlier than 300 seconds after the preceding attempt.
A lost delivery receipt repeats the same generation. An unknown newOrder
ID, terminal provider/CA failure, changed CSR, or non-extending
certificate requires explicit review rather than silently issuing a new
order. A pending DNS mutation or outstanding TXT ownership blocks a new
generation. Legacy direct-order journals must be reconciled before using
this coordinator; do not run separate direct issuance callers concurrently.
State, orders and staging candidates are deliberately retained for
inspection; automated retention/rotation is not implemented.

This is a callable coordinator, not an installed timer or production
renewal mechanism. It must be invoked by a reviewed RU188 scheduler,
with the private controller directories and SSH/CA/DNS credentials
already configured. Its tests use real local OpenSSL/Ed25519 exchange,
a fake CA issuance result and disposable controller directories. No
actual CA request, real SSH, DNS mutation or public listener activation
is performed. Production CA trust, atomic activation/rollback of the
certificate and private key, service reload, external checks, active
node authorization and live end-to-end testing are still required.

## Stage 11: trusted TLS bundle preparation and transactional selection

acme_tls_install.prepare accepts only an identical unpublished Nodekit
specification and independently pinned node identity. It reuses the local
CSR and key checks, requires the exact two regional DNS SANs, a matching
key, sufficient remaining validity and a complete CA chain. OpenSSL
verifies the chain for sslserver purpose and the base and one-label
personal DNS hostname against the system CA bundle, without accepting
a CA trust anchor from the input. The system trust store must not contain
staging roots. The caller must be a future authenticated production CA
delivery path; the current staging exchange never invokes this module.

The complete verified certificate/key pair is stored privately under
wildcard-tls/generations/<certificate SHA-256> and never overwritten.
activate rechecks the approved local CSR, validity and trust chain,
refuses non-extending replacements, serializes selection under a lock,
and writes a durable switch journal before atomically replacing the
current symlink. The integration callback receives a fixed immutable
generation directory, not two separately resolved mutable paths. Only
an explicit true service reload and health acknowledgement commits the
switch. Failure or an interrupted transaction restores the previous
selection and requests rollback health verification. A failed rollback
retains the journal and blocks further activation until reconciled.

No existing node/tls files, Certbot hooks, CoreDNS configs or services
are changed by this PR. No systemd callback is installed. Actual service
integration must pin both certificate and key to the same generation,
validate the exact authorized service config, reload only authorized
listeners, verify the served leaf fingerprint and application-level
health, and prove rollback (including no active service on an initial
failed selection). Existing legacy certificate management remains
separate. Production CA issuance and authenticated delivery, active-node
authorization, scheduler and external end-to-end testing are still
needed. The test CA exists only in disposable offline fixtures; the
production code defaults to the system trust bundle.

### Review hardening

The order journal now rejects duplicate JSON fields and pins the exact
certificate SHA-256 before cleanup/delivery. Repeated downloads for the
same order must have identical bytes; an inconsistent valid order or
malformed CA response cannot authorize delivery. The journal shape has
changed: earlier experimental journals without the certificate digest
field require reviewed reconciliation, never automatic deletion/reissue.
The renewal coordinator stops on unknown or non-staging results rather
than cycling indefinitely on an unrecognized status.

TLS bundle preparation fsyncs the candidate directory before atomic
promotion and the generation parent on reentry. It checks the key again
before copying. The switch validates the pointer after the service
callback and re-inspects the selected bundle before clearing the
journal; drift triggers rollback. These are offline checks only; the
production CA delivery, actual service reload/probe callback, and
scheduler remain unimplemented.

## Stage 12: opt-in RU188 staging runner and Nodekit runtime

The existing main-only fleet bootstrap workflow now has an explicit
`acme-runtime` phase for an independently pinned, unpublished node.
It installs only an immutable, root-owned code bundle under
`/opt/mnebyvpn-nodekit/acme-runtime`; the installer validates syntax and
refuses different existing code. The auto/bootstrap/certificate modes
and legacy Certbot hook paths remain unchanged. No service is started.
The controller role uses the same installer after its existing RU188
identity guard. Transfer only reviewed source files, never credentials.

The staging-only scheduler is the single entry for managed orders. It
requires separate owner-reviewed config and private inputs in
`/root/mnebyvpn-controller/acme-scheduler/<cc>/`:

- config.json: exact schema_version=1, country (lowercase), environment
  "staging", enabled=true, dns_write_approved=true, zone_id,
  nameservers (reviewed absolute names), account_uri (staging),
  account_key_sha256 (digest of the exact JWK file), versions (exact
  installed distribution versions of acme, josepy, cryptography, requests).
- fleet/<cc>.json and dns-intent/<cc>.json: reviewed matching inventory
  and intent with independently pinned node identity; no automatic
  discovery or trust-on-first-use for ACME exchange.
- account.jwk.json: already registered RSA staging account private JWK;
  registration.json: matching python-acme RegistrationResource.
- dns.iam-token: current narrowly scoped Yandex Cloud IAM token, refreshed
  atomically by a separately approved credential manager.
- node-ssh.key: existing restricted SSH credential; pinned host registry
  must already exist. Never commit any of these credentials.

The controller directories acme-scheduler, acme-renewal and dns-writer
must be root-only and precreated. The first tick authenticates the
target, proves delegation, reconciles the approved base/wildcard A records
through the existing writer, requires independent propagation proof,
then invokes renewal.tick. Later ticks resume the existing renewal
journal instead of invoking the A writer during an in-flight TXT
operation. Idle/blocked ticks avoid external CA sessions. A legacy direct
order blocks initial writes. The ACME network restricts resource URLs to
the staging origin, disables redirects and implicit proxies, and uses
the system CA bundle. No production CA path is enabled.

The templates in nodekit/systemd are provided for reviewed installation
on RU188 only. They are NOT installed or enabled by the workflow.
They invoke the fixed isolated Python runtime every five minutes with
a bounded timeout; the durable renewal policy determines actual work.
The scheduler logs only an allowlisted status and nonpublication flags.
No account creation, token refresh, key authorization, NS migration,
or real CA/SSH/DNS invocation has been performed by this PR.
Dependencies must be verified on the target OS before enabling the unit;
the offline tests substitute the network clients. Source API reference:
https://acme-python.readthedocs.io/en/stable/api/client.html .

Remaining: real staging account/credential and clean VPS validation,
authenticated production CA issuance/delivery, service-specific
CoreDNS reload and actual served fingerprint/DNS response proof with
rollback, active-node renewal authorization, and the final full
three-service bootstrap. Do not select or publish the staging certificate.

## Stage 13: isolated CoreDNS TLS selection and real protocol proof

The new acme_coredns_canary module connects the existing TLS transaction
to a fixed, separate systemd instance. It is not the existing customer
CoreDNS service. The template is intentionally inactive and must be
reviewed and installed separately; it binds only 127.0.0.1:18853 with no
personal routes. The runtime installer includes the new module. The
root-only invocation requires an identical unpublished node spec,
independently approved identity, prepared trusted TLS generation, and
root-private wildcard-canary-approval.json with exact schema_version=1,
node_id, hostname, spec_sha256, node_identity_sha256, canary_allowed=true,
base_ipv4, wildcard_ipv4, public_listener_allowed=false.

The callback verifies the staged CoreDNS binary digest, exact installed
unit, no systemd drop-ins and no pending daemon reload. It writes the
isolated Corefile atomically, pinning both files to the same immutable
generation. Only this dedicated instance may be started/restarted/stopped.
A foreign listener is never killed. It verifies a fresh trusted TLS
session, exact served leaf DER SHA-256, hostname, and a strictly parsed
DNS A answer for both the base domain and random 12-character wildcard
hostname, comparing exact approved IPv4 addresses. Failure returns to
the existing journaled rollback flow; the same callback verifies the
old generation, or stops the dedicated instance on initial failure.
Public listeners, existing Certbot hooks and nginx stay unchanged.

Offline tests include an actual local TLS socket with a disposable trust
anchor and DNS wire frames, plus mocked service control. Neither a real
CoreDNS instance nor systemd on a VPS is exercised in these tests.
Production CA issuance/delivery, authorization of active customer
services, actual live staging and clean-VPS end-to-end testing remain
necessary. Do not deploy the canary as a public resolver or treat it as
proof that the existing customer service has switched certificates.

## Stage 14: explicitly approved production ACME preparation

The production entry reuses the same DNS-01 order state machine, with
a separate directory origin and a separate durable order journal.
The public staging entry still rejects the production CA. The CA
network client enforces the exact environment's HTTPS origin and
disables redirects and implicit proxies.

Before requesting a production order, the controller must have a
successful, unexpired staging generation for the same approved node,
CSR, inventory, DNS intent, nameserver set and provider zone. The
staging configuration must be explicitly disabled; production takes
the same scheduler lock, so the two managed flows cannot run together.
Production independently verifies DNS A/wildcard propagation, and the
target must sign a fresh production-csr receipt after checking a
root-private production-acme-approval.json with exact node identity,
schema_version=1, production_issuance_allowed=true and
activation_enabled=false. A production account must already exist.

The controller entry is acme_production.py <cc>, invoked from the
reviewed isolated runtime on RU188 using Python -IB. Its separate
private root is /root/mnebyvpn-controller/acme-production/<cc>.
The config.json fields are the staging scheduler configuration fields
with environment=production, production account URI/key and dependency
versions, plus production_issuance_allowed=true and the exact
staging_certificate_sha256. The fleet, dns-intent, account registration,
IAM token and SSH credential are stored separately from staging.
No credentials are included in source or logs. No production timer
is provided. Repeat a tick with unchanged approval after a transient
failure; the journal prevents creating a second order after an
ambiguous newOrder result.

A completed order requires the existing TXT cleanup and a trusted
certificate chain for both names. The new signed production-stage
exchange verifies the CSR, exact SANs, key and certificate fingerprints,
time validity and system CA trust on both controller and VPS. Only the
public CSR and certificate travel over SSH. The target uses the existing
immutable TLS preparation function; it does not select or activate a
certificate. The controller durably records the signed public receipt,
then reports recorded preparation on subsequent calls rather than
claiming a fresh live health proof or creating a new order.

The tests cover real local CSR, Ed25519 signatures and disposable CA
chain validation, separate environment order journals, staged evidence
and approval guards, and mocked CA/provider operations. No actual CA
account, DNS mutation, SSH session, unit installation or public listener
has been exercised. Initial production issuance/preparation only:
production renewal scheduling, automatic activation, active-node
authorization and clean VPS end-to-end testing remain separate gates.

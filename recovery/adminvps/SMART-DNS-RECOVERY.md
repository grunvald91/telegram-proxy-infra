# Smart DNS: audited source gate and private candidate

Before the owner-authorized data-only recovery on 2027-01-01, the modern complete shared route catalog was not recoverable from the trusted checked-in source. Infra Git history has no committed complete modern catalog/Corefile; the trusted pinned Mnebyvpn app repository/tree and its history contain queue/schema, two PENDING Oracle seed records, an injected policy classifier and fixture/test examples, not the full route data. The existing shared-policy workflow builds it from live RU/DE Corefile and emits a one-day public-data-only artifact. Checked pre-compromise main SHA `9ac7b88e857a64cde16f4cd818817d21ca2b47ae` successful runs `49811457902,49482873664,49251132461,49159657263,49073445345`: GitHub returned no matching `confirmed-shared-dns-policy` artifact. Do not fetch potentially compromised server scripts/configs or assemble the actual policy from guessed host lists. Historical code, partial domain candidates and tests are not complete service data.

## Current RU188 source recovered and versioned

The owner explicitly authorized recovery of the **currently working RU188 domain list only**. A separate, disposable GitHub ref `recovery/ru188-catalog-readonly-20270101` at `1ca4fd07a15f66033a27fa7d325e4cf8f8de15eb` contains the independently authored extractor, validator and tests. It was manually dispatched as [run 53119263262](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/53119263262). The only active job read the running personal DNS policy from RU188 through the previously committed SSH host key; it did not contact FI/DE, copy any host scripts/configuration, or modify production. The configured source digest and the canonical rule digest match, and the same active container, policy identity and bytes were rechecked before export.

Artifact 18394030592 contained exactly `catalog.json` and `provenance.json`; the ZIP SHA256 `8b6eef3251801c534b45cb76c255c0841be9b9153a7acc9a29cc59ad2e68dcf3` was independently checked. The permanent copies are:

- `data/ru188-domain-catalog-20270101-7faa32db.json`: catalog SHA256 `7faa32db79ab879a1dff45e647fa4657d91937b5d9eeefce53a3dee7b3367cc7`.
- `data/ru188-domain-catalog-20270101-7faa32db.provenance.json`: original provenance/counts. 885 exact strings (809 non-family roots), 76 families, 961 canonical rules; policy SHA256 `e0c7e4e3f57f39cf1108a16f0ea333cfc4b165bcf4490263d62e3026712eb970`.

The review validated canonical encoding, full configured rule equivalence, known positive/direct controls, no own product hostnames and no credential-like labels. These are observed active route data, not a certificate that the existing server is uncompromised or that every external destination works. No keys, customer records, executable code or old arbitrary config are in the files.

The exact extractor, independent validator and offline tests are also preserved in this PR under `scripts/ru188-domain-catalog-*.py` and `scripts/test_ru188_domain_catalog_readonly.py`, without an automatic production extraction trigger.

Future catalog backups should be versioned under `data/` with a new date and hash prefix plus provenance, never overwrite sole historical evidence, preserve a reviewed source/ref/checksum and reject invalid/incomplete data. The actual replacement target still requires its own separate review pin, not an implicit public activation. Do not use the disposable extraction workflow as a production sync workflow or merge that isolated branch.

A reviewed, complete normalized data-only JSON `{"exact":[...],"families":[...]}` must be independently verified against the approved source or retained data evidence, then checked into Git as data (not a server Corefile, executable, old key or arbitrary server configuration). The current full-catalog validator requires at least 262 exact names and 75 roots; all current positive controls must be present and preserved direct-service names must not be mapped. The test fixtures are synthetic, not publishable.

Prepare a separately reviewed `targets/<node>.dns-review.json` exactly: `schema_version:1`, `node_id`, `stage_hostname`, `source_repository` (one of the two owner GitHub repos), `source_commit` (exact reviewed 40-char SHA), `source_path` (normalized file under `data/*.json`), `catalog_sha256` (SHA256 of the canonical sorted compact JSON followed by LF, identical to shared policy sync canonical encoding), `approved_complete_catalog:true`, `subscriber_publication_allowed:false`. Source must be an ancestor of the trusted checkout; no working-tree or arbitrary local file is accepted. If the catalog is added to app repo after the pinned source commit, the app source lock and reviewed checkout must also be updated deliberately; an infra data-only commit in approved main is simpler.

Dispatch manual `dns-candidate` phase (requires no SSH or host credentials). It reads the exact Git object, verifies the complete catalog/hash/route grammar and target, and derives both loopback CoreDNS and default-deny loopback SNI candidate from the same route set, preserving A/AAAA/CNAME/HTTPS/SVCB handling and substituting the new reviewed node IP only in the generated synthetic A answer. The artifact has exact hashes and no executable or key material. It cannot be deployed publicly or considered a working personal DoT service. Real fresh wildcard TLS, generic signed node/country snapshot and metering controller integration, guarded SNI destination-IP enforcement, and external TLS/DNS/HTTPS/billing/revocation are remaining gates. Nothing from a compromised server is introduced.

### Country-bound private per-user runtime

The replacement snapshot verifier now uses the existing signed snapshot
transcript with the actual replacement node/country; reuses strict bounds,
signature, freshness and durable high-water fencing. Legacy bearer identity
stays unchanged: FI uses label.fi.mnebyvpn.site with country digest, DE uses
label.dns.mnebyvpn.site with legacy SHA256 label digest. A separate signed
private runtime review binds the exact node/controller, catalog, fresh wildcard
certificate and meter transport, and a local disable marker closes access.
The private true-TLS-SNI runtime binds only 127.0.0.1, checks that review and
certificate, then reuses the existing per-question authorization, trial/paid
accounting and answer verification with an explicit country digest callback;
the original FI default remains unchanged. Offline fixtures verify both
countries, real Ed25519 signatures, expiry/gate closure and per-question meter
digest. Remaining: authenticated generic controller meter transport on the real
replacement, fresh TLS and private origin service wiring, guarded public
ingress and actual Android/HTTPS/DNS/billing/revoke E2E. No public service or
subscriber credentials have been activated.

### Replacement authenticated query metering (offline contract)
The replacement RPC uses the independently reviewed node signing identity,
country, private-release transcript SHA-256, UUIDv4 request and 15-second
timestamp/nonce. The controller signs the exact request digest and result.
App PR #310 migration 0171 keeps a separate node/release request ledger and
shares existing canonical subscription quota windows and reservations; legacy
functions do not change. The new Python client does not accept plain boolean
decisions. The transport descriptor binds the controller SSH host-key digest,
node identity and a protected local Unix socket. A separately configured
authenticated private tunnel and controller worker must exist before runtime
activation; it is not installed or started by this module. The signed private
release must independently bind the descriptor digest. No public DNS listener,
customer data export or production change is made here.

The `dns-candidate` workflow also produces a source-only private runtime
bundle and two exact, inactive systemd units. The entrypoint regenerates
Corefile and SNI configuration from the reviewed catalog, compares every
artifact byte, verifies the signed private release and enrolled keypair,
certificate, current signed snapshot/highwater and pinned meter descriptor
before starting the localhost TLS server. No public listener is created.
Install only from a separately reviewed bundle checksum on the new node;
snapshot publication, the dedicated authenticated controller forwarding,
certificate/key transfer and public activation remain explicit operator
steps. The controller Unix frame handler is available in app PR #310.

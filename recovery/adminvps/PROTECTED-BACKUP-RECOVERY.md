# Protected backup recovery: evidence, limits and rehearsal

## What is actually available
- Reviewed source commits for infra and application; current RU188 Smart DNS
  data-only catalog and provenance are durably versioned in this PR.
- The historical Full Proxy Backup v2 documentation records 2026-10-01
  sanitized infrastructure snapshots, including selected binaries and
  configs, explicitly excluding credentials and private keys. It is not a
  whole-disk, PostgreSQL, customer entitlement or uploaded-data backup.
  Do not restore old host executables/configuration as trusted code.
- The legacy backup workflow contacts both old hosts and pushes main. It is
  not suitable for this clean recovery and has not been dispatched.
- Application docs/disaster-recovery.md explicitly requires encrypted
  offsite PostgreSQL, secret material, policy store, infrastructure/profile
  and TLS/IaC backup, but reports no verified RPO/RTO. No current encrypted
  backup location, archive checksum, decryption-key availability or
  successful protected restore has been independently established here.

## Required durable protected backup contract
Keep code/nonsecret data and a signed manifest on GitHub; never commit
decrypted databases, private keys, credentials, raw bearer labels, customer
identifiers or exports. If the owner selects a private GitHub release as
offsite storage, store only authenticated encrypted ciphertext there; keep
the recipient private decryption key outside GitHub and outside the VPS,
with a separately protected recovery copy. Use a provider/offsite backup
already owned where possible, no new paid service by default.

Record backup schema version, capture timestamp/UTC, source DB/server
identity (nonsecret), trusted app/infra Git commits, PostgreSQL version,
schema migration level, exact encrypted archive SHA256+size, encryption
format and public recipient fingerprint, immutable artifact identifier,
and independently signed manifest. Retain prior verified versions, no
automatic deletion of the sole usable backup. Never upload passwords or
raw secrets in a manifest and never include secret values in Actions logs.

## Restore rehearsal (offline / isolated; no production writes)
1. Identify the owner's authorized existing encrypted backup, manifest and
   separate decryption key; check signature, ciphertext digest/size and
   capture time before decryption in a restricted disposable environment.
2. Rebuild code from pinned GitHub sources on clean infrastructure; restore
   only data, not unreviewed executables or services from old host snapshots.
3. Decrypt directly into a root-restricted work area. Inspect pg_restore
   inventory/schema version without printing customer data; reject unexpected
   extensions or executable restore content pending review. Restore into a
   disposable isolated PostgreSQL database, with outbound network blocked,
   no production tokens/webhooks, no auto-starting bot/worker/public listener.
4. Apply reviewed migrations there, validate constraints and aggregate
   row counts/revision ranges for entitlements, orders, credentials,
   subscription links, route catalog and settlement ledgers; check fixture
   behavior for issue/expire/revoke, DNS quotas and no duplicate payment.
5. Reissue/rotate compromised credentials from the trusted controller, use
   fresh node identities and TLS. Keep original opaque links/entitlements
   only when the protected restored records establish them; never fabricate.
6. Measure real recovery point and recovery time; record a nonsecret signed
   rehearsal result. Destroy only the disposable decrypted copy after
   successful checks. Never delete the original backup.

No backup was decrypted, restored, written or fetched from any old host
during this preparation. A current authenticated encrypted backup and an
independent recovery rehearsal are still prerequisites to production migration.

# Clean replacement deployment runbook

**No production operation has been performed by this PR.** The installer
builds and stages reviewed sources and signed plans on a separately approved
new host. It does not enable/start units, reload sshd, change DNS, publish
customers, contact previous VPSs, retrieve keys, or purchase infrastructure.
The original production deployment and legacy workflows remain unchanged.

## 0. Required data and independent evidence

- Reviewed app/infra commits and source-lock manifest; latest RU188
  normalized domain catalog is checked into Git with immutable data-only
  provenance (885 exact, 76 families). No code from compromised hosts.
- Identified current encrypted DB/credential backup and independent recovery
  key; verify before decryption with the [protected backup contract](PROTECTED-BACKUP-RECOVERY.md).
  Rehearse restore in a restricted disposable PostgreSQL environment. This
  actual backup/rehearsal is not yet independently evidenced.
- New foreign target in reviewed inventory (`rebuild-fi-*` or
  `rebuild-de-*`), distinct non-overlapping AWG /24, exact provider IPv4,
  independently verified Ed25519 SSH host fingerprint. New RU/BY controller
  target has exact schema `schema_version:1, role:"controller", country:"ru"
  or "by", node_id:"rebuild-ru-..." or "rebuild-by-...", ssh_ipv4,
  stage_hostname:<node_id>.mnebyvpn.site, host_key_fingerprint:"SHA256:...",
  approved_for_staging:true, subscriber_publication_allowed:false`. No old
  protected host address is permitted. No new target record is fabricated.
- Distinct node/controller signing, bootstrap/enrollment, synthetic AWG,
  customer AWG, private snapshot and forwarding keys. Keys and DB URLs
  supplied only through protected host files/private configuration; never
  GitHub logs/artifacts. A fresh signed release is required per service.

## 1. Build from GitHub, do not copy old disk images

Review and merge the intended PRs separately when explicitly authorized;
neither draft branch may deploy. The protected `adminvps-clean-replacement`
workflow runs actual stage/enrollment only from reviewed main and a new
target. The source-only `dns-candidate`, `xray-candidate`,
`telemt-candidate`, `snapshot-candidate`, `ingress-candidate` phases
produce immutable per-file manifests, no SSH. The new manual
`replacement-installer-source.yml` produces the exact installer source
subset and prints the SHA-256 of `installer-manifest.json`; it runs offline
contracts first. For forwarding source use the reviewed checkout's
`replacement_private_forwarding_bundle.py --mode bundle --output ...`.

Independently review that installer manifest digest and verify every file
before running any received installer code. On the trusted runner/host,
the following small verification uses only the reviewed artifact and the
separately supplied digest:

```sh
umask 077
# INSTALLER_SOURCE: exact unpacked source artifact; EXPECTED_INSTALLER_SHA:
# independently verified SHA-256 of its manifest from reviewed GitHub build.
python3 - "$INSTALLER_SOURCE" "$EXPECTED_INSTALLER_SHA" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]); manifest=root/"installer-manifest.json"
raw=manifest.read_bytes()
assert hashlib.sha256(raw).hexdigest()==sys.argv[2]
m=json.loads(raw)
assert m["sourceOnly"] is True and m["installed"] is False and m["started"] is False
for name, expected in m["files"].items():
    relative=pathlib.PurePosixPath(name)
    assert not relative.is_absolute() and ".." not in relative.parts
    path=root/name
    assert path.is_file() and not path.is_symlink()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==expected
assert {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}==set(m["files"])|{"installer-manifest.json"}
print("REVIEWED_INSTALLER_SOURCES=true")
PY
```

The source installer accepts only exact inventories and independently pinned
bundle manifest SHA; it verifies every source file, regenerates the DNS
candidate from reviewed Git catalog, and regenerates signed ingress/forward
plans before installing. An unexpected file, symlink, writable directory,
changed hash, unsafe existing destination, or different host identity blocks.

## 2. Preflight and stage (nothing starts automatically)

For a new foreign host, run protected workflow `stage` to install pinned
components and inactive identities then `enrollment` after independently
verifying node identity. Controller app is rebuilt from separately reviewed
app release and protected data restore, never from old executables.

For each reviewed source bundle on the correct host, use the same
installer, first plan, then explicitly gated install, then check:

```sh
export PYTHONPATH="$INSTALLER_SOURCE/nodekit:$INSTALLER_SOURCE/recovery/adminvps"
installer="$INSTALLER_SOURCE/recovery/adminvps/install_replacement_bundle.py"
python3 "$installer" --kind dns-runtime --mode plan --target "$TARGET_JSON" \
  --bundle "$REVIEWED_BUNDLE" --manifest-sha256 "$EXPECTED_BUNDLE_SHA"
MNEBYVPN_REPLACEMENT_BUNDLE_INSTALL=enabled python3 "$installer" \
  --kind dns-runtime --mode install --target "$TARGET_JSON" \
  --bundle "$REVIEWED_BUNDLE" --manifest-sha256 "$EXPECTED_BUNDLE_SHA"
python3 "$installer" --kind dns-runtime --mode check --target "$TARGET_JSON" \
  --bundle "$REVIEWED_BUNDLE" --manifest-sha256 "$EXPECTED_BUNDLE_SHA"
```

Allowed source kinds: dns-runtime, dns-candidate, telemt-runtime,
xray-runtime, snapshot-runtime, ingress-runtime, forwarding-runtime. For
telemt-runtime install/check also require `--telemt-binary-sha256` from the
independently verified official Telemt release build; installer validates
actual new-node stage binary before copying it read-only to its service
directory. It never retrieves it from an old host.

A signed plan uses `--kind ingress-plan`, `forwarding-client-plan` or
`forwarding-server-plan`; supply `--review`, `--controller`,
`--expected-review-sha256` and `--trust` + `--catalog` for ingress, or
`--descriptor` for forwarding. The installer regenerates exact files
from the signed plan before staging. Forwarding server SSH config is staged
under the new host's protected plan directory, not placed into sshd.
Create the distinct non-login service user and validate exact effective
`sshd -T -C`/syntax before a separately approved sshd reload; never
alter root or existing authorized_keys indiscriminately. Source staging
does not require daemon-reload, and no unit has an automatic activation path.

Each install/check independently observes new-host IPv4, actual host key
fingerprint and local listeners. Foreign port allocation: 51821/UDP AWG,
853/443/2053/8443/9446 TCP ingress, 18854/18855/18946/2054/9096/9447
private loopback. Reject a conflict or incorrect unit ownership. Controller
checks loopback DB/cache binds and dedicated meter bridge ports 19096–19159.
Preflight reports actual RAM and free disk; warns below 1 GiB foreign /
2 GiB controller, blocks less than 2 GiB free storage. These are conservative
staging bounds, not a production workload sizing result. Measure combined
application/DB and DNS/Telemt/Xray RAM, CPU, disk growth, and bandwidth on the
real selected VPS before consolidating further. RU/BY controller and foreign
egress remain separate identities, even where application roles share a
single host per geography.

**Rollback:** existing identical files remain; an existing differing file
is rejected before writing. New files are written atomically by no-replace
link from a private temporary file, fsynced, then rechecked against exact
manifest. On failure only this transaction's unchanged newly created files
and empty directories are removed, never pre-existing or changed files.
Each installed source bundle retains its protected manifest. If rollback
cannot prove ownership/hash, report incomplete and stop; do not auto-delete.
Upgrades must use a separately reviewed replacement release, not overwrite
the installed source identity. Public activation has a distinct watchdog,
local disable marker and rollback plan, not part of source installer.

## 3. Protected activation prerequisites on the real new host

- Install the reviewed private service releases, fresh cert/key (appropriate
  existing country wildcard for DoT and stage hostname for WS), shared
  AWG header material only through the restricted signed synthetic profile,
  exact node/controller protected signing keys and dedicated transport
  inputs. No passwords in Git. Verify per-node app migrations in isolated
  restored DB and create only the scoped controller roles.
- Stage dedicated snapshot forced-command identity (signed DNS/Xray
  snapshots with exact ACK), private DNS meter and Telemt SSH forwarding
  (local-only restricted user and known host/key). Run the separate
  controller worker modes only after the signed release and review gates.
  DNS and Xray refresh signed snapshots; Telemt mirrors existing active paid
  credentials; AWG scheduler stages/revokes only current eligible bearer
  entitlements. No publication until independent E2E and release review.
- Verify local private DNS origin/DoT, Xray loopback WS/REALITY, Telemt
  authenticated API/mirror expiry and AWG peerless signed runtime/egress.
  Actual service starts, fresh TLS, account creation, DB initialization,
  sshd reload and real tunnel configuration are intentionally excluded
  from source-only installation.

## 4. External acceptance requiring VPS and independent runner

None of these has happened for a fresh replacement. They cannot be
truthfully marked green from fixture-only CI.

1. AWG direct new host: actual signed synthetic .253 grant, fresh encrypted
   handshake, ping, bidirectional bytes, HTTPS exact egress IPv4, signed
   revoke, independent runner proof and reviewed pool admission.
2. DoT/DNS: real TLS SNI on country hostname, current per-user snapshot,
   authorized paid/trial vs expired/refunded/unknown labels, shared quota
   reserve/settle/release, actual routed/direct DNS, HTTPS through allowlisted
   SNI, denial of private/metadata destination and arbitrary host. Confirm
   private meter transport works under load and rejects tampering/replay.
3. Telemt: actual Telegram client through synthetic account, exact FakeTLS,
   authenticated API create/expiry/disable, protected persistent mirror,
   reboot/renewal and revoke with no old canonical state mutation.
4. Xray: actual WS TLS upgrade and HTTPS egress, actual REALITY handshake
   with fresh reviewed keys, expiry/revoke and snapshot-loss fail-closed
   behavior. Verify local destination deny and independent network egress
   enforcement; no synthetic credential in customer allocation.
5. Restricted public canary: signed ten-minute runner-IP allowlist and
   actual public ingress ports, watchdog expiry/stop. Then separately test
   intended RU/BY relay route with direct foreign egress, relay DNS/port/
   firewall and independent client probe. Only after six distinct service
   proof digests and operator review create public ingress release and
   independent AWG/Xray publication reviews.
6. Existing opaque subscription endpoint and cabinet remain; verify
   authenticated live existing client profiles, renew/refund/revoke and
   old legacy fallbacks before cutover. Existing standalone numeric-IP
   Telemt links require retaining/forwarding old IP temporarily or deliberate
   reissue; future links should use stable reviewed DNS. Standalone legacy
   VLESS UUIDs require verified protected prior state or reissue; do not
   pretend reconstructed credentials are identical. Existing bearer
   subscription URL can deliver new signed profiles after explicit review.
7. Verify recoverability from actual encrypted backup, record real RPO/RTO,
   perform explicit DNS/cert/endpoint cutover and rollback rehearsal. Do not
   cancel existing VPS before actual acceptance and backup restoration.

The source and data-only catalog contracts, fixtures and all reviewed code
are durable in GitHub draft PRs. Actual protected inputs, independent
release/E2E signatures, current encrypted backup and new provider/VPS
availability remain operational prerequisites; no secret or host has been
retrieved, purchased or altered.

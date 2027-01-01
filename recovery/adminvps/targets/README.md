# Approved replacement targets

Commit `<node_id>.json` only once a clean VPS is acquired and its Ed25519 SSH host key independently verified through provider console. Do not put private keys here. `node_id` must be `rebuild-fi-<id>` or `rebuild-de-<id>`, with 4–16 lowercase letters/digits in `<id>`. `stage_hostname` is `<node_id>.mnebyvpn.site`, **not** a live country hostname. Fields: `schema_version` (1), `country` (`fi` or `de`), `node_id`, `ssh_ipv4` (new public IPv4), `stage_hostname`, `host_key_fingerprint` (`SHA256:...` from the provider console), `awg_pool` (explicit canonical non-overlapping /24 in 10.73.0.0/16, excluding live 10.73.91.0/24; verify availability in controller allocations before approving), `approved_for_staging` (true), `subscriber_publication_allowed` (false). Never modify old fleet inventory to slip a replacement into an existing identity. The workflow only stages inactive services. No target is currently approved by this PR.

## Phase `enrollment` (public trust only)

After staging, obtain the fresh node's Ed25519 **public** SPKI SHA-256 from the new independently pinned machine. Record reviewed `<node_id>.enrollment.json` containing exactly:

- `schema_version`: `1`
- `node_id`, `stage_hostname`: identical to approved replacement inventory.
- `node_public_sha256`: fresh node SPKI hash (64 lowercase hex characters).
- `controller_public_spki`: canonical standard Base64 of the trusted controller's 44-byte Ed25519 DER SPKI. `controller_public_sha256`: independently verified SHA-256 of that raw DER.
- `enrollment_ssh_public`: plain `ssh-ed25519 <base64>` dedicated controller-to-node enrollment public key (no options/comment). `enrollment_ssh_sha256`: SHA-256 of the decoded SSH public blob; do not use the login/deploy key, node identity, or controller signing key.
- `approved_for_enrollment_stage`: true; `subscriber_publication_allowed`: false.

The same workflow accepts `phase=enrollment` (main, approved replacement only, separately scoped protected environment), verifies identity pins, installs an immutable reviewed handler and controller public key, then authorizes only the restricted SSH forced command and checks its presence. It does not run the DB registrar, enroll/activate the node, create grants or change DNS. All private keys stay in their original trusted locations. If keys/identities differ, stop, rather than deleting old keys or overwriting records.

# Controller enrollment after replacement public trust staging

This step is independent from activation/publication. Run only on a trusted canonical controller, not the old potentially compromised foreign VPS and not GitHub Actions. Its DB is already deployed/restored from appropriate trusted data, with the schema in the reviewed `Mnebyvpn` application. Its app release must be a newly built, root-owned immutable release in `/opt/mnebyvpn-controller/releases/8547c6eacd5d161e0830f9346da0c2af7f889311` from that **exact GitHub commit**. In particular never copy an old server runtime into that location and name it after the commit. The two directly invoked application source files are additionally checked by SHA256 at runtime and in CI.

The node has been prepared by the new manual workflow `phase=stage` then `phase=enrollment`. The operator has independently verified the new host Ed25519 fingerprint via provider console and the public SPKI of the new locally generated node. The reviewed `target` and `trust` objects are the same public records used by the workflow, not HTTP inputs from customers. Separately approve exactly one DB inventory entry matching new node ID, stage host and base64url public SPKI; the existing application `beginNodeEnrollment()` refuses any unapproved/mismatching row. The controller tool deliberately does not insert/approve records or migrate the DB implicitly. Never reuse the compromised old identity or credentials.

On the trusted controller, create a root-owned mode 0600 config containing exactly: `target`, `trust`, `nodeSpkiFile` (absolute root-only path holding new **public** DER SPKI, not a private key), `knownHostsFile` (absolute root-only file containing exactly `stage_hostname ssh-ed25519 <provider-verified public host key>\n`), `sshIdentityFile` (absolute root-only path of the dedicated controller enrollment SSH private key, not bootstrap SSH key), `controllerSigningKeyFile` (existing protected signing key on trusted controller, matching independent public fingerprint), `applicationRelease` and `applicationCommit` as above. Keys are separate and actual public key matches reviewed digest. Use fresh keys if old ones may be compromised. Set `DATABASE_URL` only via a root-protected environment with the existing limited enrollment role, never pass it as CLI argument or write it to GitHub. Protect config parent directories from nonroot writes.

Run the GitHub-reviewed `controller_enrollment.mjs` on that controller (Node 22+):

```sh
# DATABASE_URL already provided securely on that trusted controller.
MNEBYVPN_ENV=production MNEBYVPN_REPLACEMENT_ENROLLMENT=enabled \
  node --experimental-strip-types /opt/recovery/controller_enrollment.mjs /root/mnebyvpn-controller/replacement-enrollment.json
```

The only success is `state=testing, published=false`. If any proof fails, check why; do not repeat with a different identity or bypass pin. The database keeps a five-minute one-use challenge. `controller_enrollment.mjs` reuses its generic transaction and signs a shorter authenticated transport expiry for skew, with the original DB expiry unchanged. No new runtime approval, subscription, DNS, firewall or customer access is created in this step. A later separately verified activation and end-to-end tests are required.

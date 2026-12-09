# Smart DNS fleet catalog parity — first stage

The existing DE shared CoreDNS stable checkpoint remains the source of routing rules. The existing Telegram owner queue stays the intake and approval mechanism; this change neither adds a second editable catalog nor activates domains.

The live readiness job now compares the entire parseable DE catalog with the running RU/DE SNI maps, personal policies and FI CoreDNS/SNI. Exact and family coverage are reported separately; the source checkpoint must match. Missing and unverified snapshots are distinct. CapCut apex and www are explicitly checked. Its application-specific API, login and media dependencies remain unverified.

The daily read-only audit publishes counts, source digest and CapCut coverage, not arbitrary owner domain names or raw configs. It is not wire-level acceptance. Existing Google-specific reviewed refresh remains unchanged. The next release must implement safe generic reconciliation of confirmed changes, including removals, country readback, version receipts, and onboarding. Never distribute a temporary canary or infer that a user application works from a config match.

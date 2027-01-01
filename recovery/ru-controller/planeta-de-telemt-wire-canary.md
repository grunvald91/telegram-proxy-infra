# Held Planeta → DE Telemt wire canary (review only)
 
This is a non-publication candidate, not an instruction to run against production.
The existing owner synthetic E2E is obsolete for this test: its immutable old
web image, empty manual-sales/credential-table assertions, and main-push-only
trigger cannot be safely reused. It does not test the MTProto wire.
 
Before an independent live-driver review:
 
1. Verify DE89 host key, actual direct-ozon Telemt API endpoint and service
   ownership on the existing approved private management channel. Do not edit
   existing config or install replacement nodekit on DE89. Obtain a narrowly
   approved temporary Unix-socket admin transport to the existing API; no public
   admin API, no credential values in Git/GitHub/logs.
2. On Planeta only, start the fixed held loopback relay
   127.0.0.1:19446 → 89.125.90.101:9446. Bound its lifetime and connection count;
   inspect actual socket bind and process ownership, refuse if occupied. Keep
   all other listeners and firewall unchanged. Stop and prove cleanup in finally.
3. Independently review and immutably pin a real FakeTLS-capable probe (e.g.
   https://github.com/alimghmi/mtproxychecker, not yet approved). Audit its source
   and dependency hashes, ensure it validates req_pq_multi/resPQ nonce, no
   Telegram account or message, no network except this loopback destination,
   no logs of any secret, no subprocess argument containing the secret. Pass the
   randomly generated 16-byte secret in memory only, append the exact known
   FakeTLS domain in the client, DC 2, connect ≤2s and response ≤4s. Do not treat
   TCP, camouflage TLS, or absence of an error as a valid resPQ.
4. Bind the existing TelemtAdminClient after the exact asynchronous ACK fix
   (app PR #311, CI passed, not merged at the time of this document) to the
   private channel. Invoke the orchestration with the fixed review object only
   after the driver and separate live execution are approved. Assert initial
   absence, one 120-second random user, exact runtime identity and expiration,
   a wrong secret cannot yield valid resPQ, one valid wire proof, and cleanup.
   An ambiguous mutation must still attempt revocation. A failed cleanup is a
   blocker; the expiry serves as defense-in-depth. No real user may be selected.
5. The final negative test is a *fresh* connection after API revoke, not proof
   of closing already established sessions. Do not publish, change DNS,
   customer links, or release flags on the basis of this test.
 
The included GitHub workflow executes only in-process mocks, no network,
secrets or live job. The live driver is deliberately unimplemented until the
private management route, immutable client dependency and reviewer approval are
confirmed. It is not safe to substitute an arbitrary HTTP/SOCKS proxy or a
different public target.

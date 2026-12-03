# MNEBYDNS Google Flow coverage audit

Tracking issue [#555](https://github.com/grunvald91/telegram-proxy-infra/issues/555).

## Browser evidence on 2026-11-29

A clean, signed-out Chromium 158 session recorded request hostname, resource type and response status. It used the workspace network for this observation.

| Host | Observation |
|---|---|
| `flow.google` | Document returned HTTP 301 and led to `flow.google.com`. |
| `labs.google` | `/fx/tools/flow` returned HTTP 308 and led to `flow.google.com`. |
| `flow.google.com` | Document returned HTTP 200 and displayed Sign in. |
| `fonts.googleapis.com` | Stylesheet returned HTTP 200. |
| `fonts.gstatic.com` | Font returned HTTP 200. |
| `www.gstatic.com` | Scripts, styles and images returned HTTP 200. Public media returned HTTP 206. |
| `accounts.google.com` | The Flow page links to Google Accounts for sign-in. |
| `support.google.com` | Google publishes the Flow help article here. |
| `aisandbox-pa.googleapis.com`, `aisandbox-pa-webchannel.clients6.google.com`, `lh3.googleusercontent.com` | Public HTML references. Actual workflow use remains unverified. |
| `flow-content.google` | Authenticated workflow use remains unverified. |

Sources [Flow](https://flow.google.com/), [original entry](https://flow.google/), [Labs entry](https://labs.google/fx/tools/flow), [Flow help and account requirements](https://support.google.com/flow/answer/16353333).

The earlier [PR #47](https://github.com/grunvald91/telegram-proxy-infra/pull/47) describes a 30-minute canary for 60 names and 8 media zones. Current coverage comes from the live read-only matrix.

## Coverage report

The existing [FI Smart DNS final live readiness workflow](../.github/workflows/fi-dns-final-live-readiness.yml) compares the live DE shared Corefile, RU ingress and DE egress SNI maps, running DE personal policy when found, and the active FI Corefile and SNI map. The RU legacy DoT wire check verifies `A`, `AAAA`, `CNAME`, `HTTPS` and `SVCB`. FI checks the loopback DNS origin and public TLS separately. HTTP results contain only status and an allowlisted redirect hostname. An unavailable source, syntax that cannot prove a match, and untested customer access stay visible in the report.

The weekly run refreshes candidates from the [Google product catalog](https://about.google/products/), [Workspace](https://knowledge.workspace.google.com/admin/security/firewall-and-proxy-settings), [Gemini](https://knowledge.workspace.google.com/admin/generative-ai/gemini-app/gemini-app-firewall-settings), [Chrome](https://support.google.com/chrome/a/answer/6334001), and [Android Enterprise](https://support.google.com/work/android/answer/10513641). Source patterns are evidence for review. Service hosts for Chrome updates, Android notification delivery and shared hosting require purpose-specific evidence before any routing change. The local collection succeeded for Products, Workspace and Gemini. Chrome and Android returned HTTP 429 to the local collector, and the official pages remain available for manual review.

## Rollout and acceptance

Use the [existing exact-host owner queue](../.github/workflows/mnebydns-owner-domain-reconcile-20261110.yml) for a verified missing public Flow hostname. Recheck the coverage matrix after confirmation and use the shared DE Corefile input for [FI route derivation](../nodekit/fi_shared_routes.py). Before a customer rollout, verify that the proposed change is additive and that the country-specific personal listeners use the new rules. The audit makes zero route, customer, or service state changes.

Complete account acceptance separately on DE and FI personal DNS with VPN off. Sign in, open a project, generate an image and video, preview them, and download them. Record only stage, country, result, hostname and HTTP status of a failure. Keep signed URLs, tokens, cookies, content and profile names off the report. A Google account, subscription, age or region error is an app result and does not establish a DNS or TLS failure.

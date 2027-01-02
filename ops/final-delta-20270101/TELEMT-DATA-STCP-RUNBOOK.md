# Planeta ↔ DE private Telemt data STCP (2027-01-02)

Scope: only the existing DE Telemt TCP data listener 9446. No admin API, database port, existing controller, BandBook, Telegram API route, or public listener is modified.

## Rebuild

- Source-controlled installer: `ops/final-delta-20270101/install-telemt-data-stcp.py`; fixture `--selftest`.
- Existing mutually authenticated FRP server on DE port41907 remains unchanged. The exact verified existing client binary SHA256 is `60c63c44c710ebd4bd19f2797e97d95ddc6d648db650549e56ab786a81fd7810`.
- Existing DE config `/root/planeta-de-frp-production-held-20270101/visitor-final-owner-telemt.toml` SHA256 `1ec9952b356977e464446b562e9b72c804a3343bdd049c2cd47998c4b1f39adb`. Existing Planeta config `/root/migration-20270101/staging/mneby-replacement-review-20270101/controller-production-held/frp-production-held/client-final-owner-telemt.toml` SHA256 `7c28d92931ebc2bfd64f31be4e381c77d7f2682e86ded1a650582f9caa6788e6`. The installer accepts only the exact approved global TLS/auth fields and derives a separate FRP user and route.
- Generate a fresh one-time root-only RSA recipient on Planeta in `/run/mneby-telemt-data-key-20270102`, mode0700; 3072-bit key files0600. Send only public PEM in an explicitly reviewed fresh gate.
- DE provider uses fresh random 256-bit STCP key, encrypted with recipient RSA-OAEP SHA256; only ciphertext leaves DE. The Planeta installer decrypts in memory and removes its ephemeral recipient files. Never publish raw configurations, existing tokens, TLS private keys, or route key.
- Both hosts hold their distinct route config in `/etc/mneby-telemt-data-20270102/data.toml`, root0600; generated service files in `/etc/systemd/system/`, enabled.

## Exact topology

DE service `mneby-telemt-data-de-provider.service` registers STCP proxy `mneby-telemt-data-de9446` to `127.0.0.1:9446`. Planeta service `mneby-telemt-data-planeta-visitor.service` binds only `127.0.0.1:19946`. Both use separate FRP user `mneby-telemt-data`; all existing auth/TLS transport protections retained.

Actual DE installation receipt run53285587957, job165018120782: private STCP persistent; existing transport PID unchanged; existing config unchanged; no new public listener. Planeta actual same receipt over pinned SSH. Offline fixture run53285557052 and local protected in-memory renderer PASS.

## Failure/rollback

Before public ingress, verify real MTProto protocol using existing authorized synthetic owner grants. If unavailable, stop/disable only these two exact units and remove their own generated service/config files after digest and ownership checks. Do not touch the existing shared FRP server or other clients. No public listener or customer credential changes are implied by this installation. Public ingress requires separate user-authorized gate and live proof.

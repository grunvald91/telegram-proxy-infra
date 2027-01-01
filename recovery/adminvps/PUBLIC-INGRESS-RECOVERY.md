# Coordinated ingress on one new reviewed foreign node

The `ingress-candidate` phase builds source only. The signed-plan renderer
can generate exact inactive Nginx configs and systemd templates after operator
review of the node public IP, enrolled identities, three private service
releases, RU188 versioned catalog and fresh WebSocket TLS certificate. No
public listener is installed, started or published by the candidate.

Ports are deliberately disjoint: existing AWG UDP 51821; DNS-over-TLS TCP
853 to private 18854; REALITY TCP 2053 to private 2054; Telegram Proxy TCP
9446 to private 9447; TLS WebSocket TCP 8443 to private Xray 18946 with the
existing /mnebyvpn-vpn/ws route; domain-limited Smart DNS SNI TCP 443 in a
separate Nginx process. Admin API 9096 remains loopback-only. The front
accepts only the reviewed new IPv4 (no wildcard bind) and fixed local routes.
SNI uses the same versioned RU188 allowlist, default deny, bounded concurrent
connections, separate unprivileged user, and systemd IP-deny for local,
metadata, multicast and reserved destinations. Verify actual kernel egress
restrictions before public approval; do not trust an unsupported cgroup
network policy. Xray additionally has its own private destination deny rules.

The first signed canary release accepts only one independently reviewed
external runner IPv4, expires within 600 seconds, and forbids subscriber
publication. Use it for actual external authenticated DNS/DoT/SNI,
Telegram-client, WebSocket and REALITY checks after local bound checks;
AWG has its own independent signed grant/handshake/revoke proof. A distinct
production release requires exact independent proof digests for DNS, SNI,
Telemt, WS, REALITY and AWG, plus explicit subscriber publication approval,
and expires within seven days (renew deliberately). Private runtime gates
and application publication gates remain separate. The watchdog validates
the signed release, cert, catalog, config fingerprints, service status and
loopback listener ownership, with signed expiry dependency for the public
front and SNI services. No secret, private key, account or existing route
is exported. A public release is not a substitute for the actual new-node
test, protected restore rehearsal, or explicit DNS/cabinet cutover plan.

The Russian/Belarus controller/relay role and foreign VPN egress remain
separate identities even when their local service processes are colocated
on one VPS per region. Test a direct foreign endpoint first, then separately
verify the intended RU/BY relay/ingress, actual provider support and
cross-region route; this renderer never contacts existing RU188/DE89/FI217.

# Telegram Proxy replacement (not yet customer-ready)

The trusted release pin is Telemt 3.5.17. The nodekit stage installs an inert
candidate (TCP 127.0.0.1:9447; API disabled; empty user map; no systemd install).
The historic FI loopback workflow found the release rejects an empty user map.
The new protected `telemt-smoke` phase tests a **new reviewed node only**, with
a runner-independent verification of the official release archive and executable
SHA256, and a disposable config containing a newly generated disabled synthetic
entry. The real stage remains unchanged. It checks the new node's address and
testing state, launches an unprivileged transient systemd service for at most 65
seconds, verifies TCP loopback and PID, stops the exact owned unit, verifies
ports are gone, then removes its private temporary files. No synthetic token or
journal is exported. No old host is contacted.

This phase is not a test of customer protocol traffic: it proves only a bounded
startup on loopback. Offline PR tests mock host commands; no live execution has
occurred. Before real activation, the separate private admin API transport,
entitlement lifecycle/expiry and revocation, public TLS endpoint and route,
and new-node external synthetic-client tests must be independently verified.
Do not reuse a compromised host's secrets, configuration or access map.

#!/usr/bin/env bash
# Shared CoreDNS config-change readiness check. Never blindly restart a
# resolver that already has the tested CoreDNS reload plugin configured.
set -Eeuo pipefail
if [[ "$#" == 1 && "$1" == --de-vpn-health ]]; then
  service=mnebyvpn-vpn-provisioner.service
  if ! systemctl is-active --quiet "$service" ||
     ! curl --noproxy '*' --fail --silent --max-time 5 --max-filesize 4096 \
        http://10.66.77.1:18944/healthz |
        python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("healthy") is True else 1)' 2>/dev/null; then
    echo "owner_domain_preflight_service_unhealthy=$service" >&2
    exit 3
  fi
  echo 'owner_domain_de_vpn_child_healthy=true'
  exit 0
fi
[[ $# == 1 && "$1" == /opt/mnebydns-dot/Corefile ]] || exit 2
dns="$1"
service=mnebydns-dot.service
systemctl is-active --quiet "$service"
old_pid="$(systemctl show --value -p MainPID "$service")"
[[ "$old_pid" =~ ^[1-9][0-9]+$ ]] || exit 3

if grep -Fxq '    reload 5s 1s' "$dns"; then
  # The reload plugin picks up atomic Corefile replacements automatically.
  # Let it observe the change and require that the serving PID remains stable.
  /opt/mnebydns-dot/coredns -plugins 2>&1 | grep -Eq '(^|[[:space:].])reload([[:space:]]|$)'
  sleep 7
  current_pid="$(systemctl show --value -p MainPID "$service")"
  [[ "$current_pid" == "$old_pid" ]] || {
    echo 'mnebydns_reload_pid_changed=true'
    exit 3
  }
  echo 'mnebydns_reload_without_restart=true'
else
  # Do not interrupt live Android Private DNS sessions just to update
  # a hostname route. Old CoreDNS deployments lacking reload must be
  # migrated separately with a reviewed maintenance/rollback window.
  # Route controllers fail closed and restore their own staged Corefile.
  echo 'mnebydns_legacy_restart_refused_no_reload=true' >&2
  exit 5
fi

for attempt in $(seq 1 20); do
  if systemctl is-active --quiet "$service" &&
     ss -H -lnt 'sport = :853' | grep -Fq '89.125.90.101:853'; then
    echo 'mnebydns_dot_listener_ready=true'
    exit 0
  fi
  sleep .2
done
echo 'mnebydns_dot_listener_missing=true'
exit 4

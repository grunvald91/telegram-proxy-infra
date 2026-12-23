#!/usr/bin/env bash
# Install only the public Finland AWG UDP ingress on RU188.
set -Eeuo pipefail
umask 077
: "${RU_PASSWORD:?RU188 password is required}"
test -f ops/mnebydns-owner-ssh-known_hosts
grep -q '^188\.120\.254\.223 ssh-ed25519 ' ops/mnebydns-owner-ssh-known_hosts
SSHPASS="$RU_PASSWORD" sshpass -e ssh -T -F /dev/null \
  -o UserKnownHostsFile="$PWD/ops/mnebydns-owner-ssh-known_hosts" \
  -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes \
  -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o ForwardAgent=no \
  -o ClearAllForwardings=yes -o ControlMaster=no -o PubkeyAuthentication=no \
  -o PreferredAuthentications=password -o ConnectTimeout=12 -o LogLevel=ERROR \
  root@188.120.254.223 'bash -se' <<'RU'
set -Eeuo pipefail
umask 077
exec 9>/run/lock/mnebyvpn-fi-awg-ingress.lock
flock -w 15 9
svc=mnebyvpn-fi-awg-ingress.service
conf=/etc/mnebyvpn-fi-awg-ingress.conf
unit=/etc/systemd/system/$svc
work=$(mktemp -d)
rule_added=0
files_added=0
success=0
cleanup() {
  local rc=$?
  trap - EXIT
  if [[ "$success" != 1 ]]; then
    if [[ "$rule_added" == 1 ]]; then
      ufw --force delete allow in on ens3 to 188.120.254.223 port 51821 proto udp >/dev/null || true
    fi
    if [[ "$files_added" == 1 ]]; then
      systemctl disable --now "$svc" >/dev/null 2>&1 || true
      rm -f -- "$conf" "$unit"
      systemctl daemon-reload || true
    fi
    echo FI_UDP_INGRESS_DEPLOYMENT=FAILED
  fi
  rm -rf -- "$work"
  exit "$rc"
}
trap cleanup EXIT
test -x /usr/sbin/nginx
test -f /usr/lib/nginx/modules/ngx_stream_module.so
ip -4 addr show dev ens3 | grep -q '188\.120\.254\.223/'
ufw status | grep -q '^Status: active$'
cat > "$work/nginx.conf" <<'NGINX'
load_module /usr/lib/nginx/modules/ngx_stream_module.so;
worker_processes 1;
pid /run/mnebyvpn-fi-awg-ingress/nginx.pid;
error_log stderr warn;
events { worker_connections 4096; }
stream {
    server {
        listen 188.120.254.223:51821 udp;
        proxy_pass 217.11.167.91:51821;
        proxy_timeout 120s;
        proxy_buffer_size 16k;
    }
}
NGINX
cat > "$work/service" <<'UNIT'
[Unit]
Description=MNEBYVPN Finland AWG UDP ingress
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
DynamicUser=yes
RuntimeDirectory=mnebyvpn-fi-awg-ingress
RuntimeDirectoryMode=0750
ExecStartPre=/usr/sbin/nginx -t -c /etc/mnebyvpn-fi-awg-ingress.conf -p /run/mnebyvpn-fi-awg-ingress/
ExecStart=/usr/sbin/nginx -c /etc/mnebyvpn-fi-awg-ingress.conf -p /run/mnebyvpn-fi-awg-ingress/ -g "daemon off;"
Restart=on-failure
RestartSec=3
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LimitNOFILE=16384
[Install]
WantedBy=multi-user.target
UNIT
# Never overwrite an unknown existing unit, config or listener.
if [[ -e "$conf" || -e "$unit" || -L "$conf" || -L "$unit" ]]; then
  test -f "$conf" && test ! -L "$conf" && cmp -s "$work/nginx.conf" "$conf"
  test -f "$unit" && test ! -L "$unit" && cmp -s "$work/service" "$unit"
else
  test -z "$(ss -H -uan 'sport = :51821')"
  files_added=1
  install -m 0644 "$work/nginx.conf" "$conf"
  install -m 0644 "$work/service" "$unit"
  systemctl daemon-reload
fi
systemctl enable --now "$svc" >/dev/null
for i in {1..10}; do
  if systemctl is-active --quiet "$svc" && ss -H -lun 'sport = :51821' | grep -q '188\.120\.254\.223:51821'; then break; fi
  sleep 1
done
systemctl is-active --quiet "$svc"
ss -H -lun 'sport = :51821' | grep -q '188\.120\.254\.223:51821'
rule=(-d 188.120.254.223/32 -i ens3 -p udp -m udp --dport 51821 -j ACCEPT)
if ! iptables -C ufw-user-input "${rule[@]}" 2>/dev/null; then
  # The exact port was absent from every firewall rule in preflight.
  ufw allow in on ens3 to 188.120.254.223 port 51821 proto udp comment 'MNEBYVPN Finland AWG relay' >/dev/null
  rule_added=1
fi
iptables -C ufw-user-input "${rule[@]}"
systemctl is-enabled --quiet "$svc"
success=1
echo FI_UDP_INGRESS_DEPLOYMENT=PASS
echo FI_UDP_INGRESS_LISTENER=PASS
echo FI_UDP_INGRESS_FIREWALL=PASS
RU

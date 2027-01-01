#!/usr/bin/env bash
# Install standard distro Squid; never start its default/public listener.
# Two separately authenticated CONNECT-only loopback instances.
set -Eeuo pipefail
umask 077
[[ $(id -u) == 0 ]]
base=/var/lib/planeta-app-egress
cfg=/etc/planeta-app-egress
[[ $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print $2}') == SHA256:+SqoDNS4YTI9OKHifsEpbLwWof6oXONbdFX+GLSTlC0 ]]
test -d "$base/inbox"
test -f "$base/inbox/claimed" && test ! -L "$base/inbox/claimed"
[[ ! -e "$cfg" && ! -L "$cfg" ]]
for name in servgo eunoia; do
  f="$base/inbox/$name"
  test -f "$f" && test ! -L "$f"
  test "$(stat -c %U "$f")" = planeta-egress-enroll
  test "$(wc -l < "$f")" -eq 1
  grep -Eq "^$name:"'\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$' "$f"
done
! command -v squid >/dev/null
! systemctl is-active --quiet squid.service
for p in 3181 3182 3128; do ! ss -H -ltn "sport = :$p" | grep -q .; done
before=$(sha256sum /etc/ssh/sshd_config.d/90-mneby-planeta-tg-relay.conf | awk '{print $1}')
# Suppress package default auto-start while preserving other units.
systemctl mask squid.service >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends squid >/dev/null
test -x /usr/lib/squid/basic_ncsa_auth
getent passwd proxy >/dev/null
test "$(systemctl is-enabled squid.service)" = masked
! ss -H -ltn 'sport = :3128' | grep -q .
install -d -o root -g proxy -m 750 "$cfg"
for name in servgo eunoia; do
  install -o root -g proxy -m 640 "$base/inbox/$name" "$cfg/$name.htpasswd"
done
# Remove only the new one-time enrollment access; final credentials stay local.
rm -- "$base/planeta-egress-enroll/.ssh/authorized_keys"
chmod 700 "$base/inbox"
chown root:root "$base/inbox"
for f in "$base/inbox/servgo" "$base/inbox/eunoia"; do rm -- "$f"; done
userdel planeta-egress-enroll
for name in servgo eunoia; do
  if [[ "$name" == servgo ]]; then
    port=3181
    allowed='www.googleapis.com api.telegram.org graph.instagram.com graph.threads.net graph.facebook.com openrouter.ai'
  else
    port=3182
    allowed='api.telegram.org openrouter.ai'
  fi
  file="$cfg/$name.conf"
  cat > "$file" <<CONF
http_port 127.0.0.1:$port
visible_hostname planeta-$name-egress
pid_filename /run/planeta-$name-proxy/squid.pid
cache_effective_user proxy
cache_effective_group proxy
cache_mem 8 MB
cache deny all
access_log none
cache_log /dev/null
cache_store_log none
logfile_rotate 0
shutdown_lifetime 1 seconds
auth_param basic program /usr/lib/squid/basic_ncsa_auth $cfg/$name.htpasswd
auth_param basic children 2
auth_param basic credentialsttl 1 hour
auth_param basic realm Restricted application egress
acl local_source src 127.0.0.1/32
acl connect_method method CONNECT
acl tls_port port 443
acl approved dstdomain -n $allowed
acl disallowed_destination dst 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 ::/128 ::1/128 ::ffff:0:0/96 fc00::/7 fe80::/10 ff00::/8
acl approved_user proxy_auth $name
http_access deny !local_source
http_access deny !connect_method
http_access deny !tls_port
http_access deny !approved
http_access deny disallowed_destination
http_access allow approved_user
http_access deny all
CONF
  chmod 640 "$file"; chown root:proxy "$file"
  unit="/etc/systemd/system/planeta-$name-proxy.service"
  test ! -e "$unit" && test ! -L "$unit"
  cat > "$unit" <<UNIT
[Unit]
Description=Planeta $name restricted loopback HTTPS egress
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=planeta-$name-proxy
RuntimeDirectoryMode=0755
ExecStartPre=/usr/sbin/squid -k parse -f $file
ExecStart=/usr/sbin/squid -N -f $file
Restart=on-failure
RestartSec=3
PrivateTmp=true
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
MemoryMax=128M
TasksMax=32

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$unit"
  /usr/sbin/squid -k parse -f "$file" >/dev/null 2>&1 || { echo "CONFIG_PARSE_FAILED $name"; exit 1; }
done
systemctl daemon-reload
systemctl enable --now planeta-servgo-proxy.service planeta-eunoia-proxy.service >/dev/null
for i in $(seq 1 10); do
  if ss -H -ltn 'sport = :3181' | grep -q '127.0.0.1:3181' && ss -H -ltn 'sport = :3182' | grep -q '127.0.0.1:3182'; then break; fi
  sleep 1
done
for name in servgo eunoia; do
  if [[ "$name" == servgo ]]; then port=3181; else port=3182; fi
  systemctl is-active --quiet "planeta-$name-proxy.service"
  test "$(ss -H -ltn "sport = :$port" | awk '{print $4}')" = "127.0.0.1:$port"
  unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
  for probe in 'https://api.telegram.org/:407' 'https://example.com/:403' 'https://127.0.0.1/:403' 'https://api.telegram.org:8443/:403'; do
    url=${probe%:*}; expected=${probe##*:}
    code=$(curl -sS --proxy "http://127.0.0.1:$port" --noproxy '' --max-time 10 -o /dev/null -w '%{http_connect}' "$url" 2>/dev/null || true)
    test "$code" = "$expected" || { echo "NEGATIVE_CHECK_FAILED $name $expected $code"; exit 1; }
  done
  echo "DE89_${name}_PROXY_LISTENER_NEGATIVE_TESTS=PASS"
done
test "$(sha256sum /etc/ssh/sshd_config.d/90-mneby-planeta-tg-relay.conf | awk '{print $1}')" = "$before"
! ss -H -ltn 'sport = :3128' | grep -q .
echo DE89_ISOLATED_PROXY_READY
echo DE89_EXISTING_TG_RELAY_CONFIG_UNCHANGED

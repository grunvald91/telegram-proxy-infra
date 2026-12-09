set -Eeuo pipefail
export LC_ALL=C
country=mnebyvpn-fi-dns-country.service
state=/var/lib/mnebyvpn-nodekit/fi-test-01/dns-auth
phase=identity
trap 'printf "FI_DNS_NODE_RESTORE_BLOCKED=%s\n" "$phase" >&2' ERR
test "$(id -u)" = 0
ip -o -4 address show | grep '217\.11\.167\.91/' >/dev/null
phase=committed_country_runtime
for pair in 'country-dataplane.enable fi-dns-country-v2' 'customer-dataplane.enable fi-dns-customer-v1' 'public-dot.enable fi-public-dot-v1'; do
  read -r name content <<< "$pair"
  path="$state/$name"
  test -f "$path" && test ! -L "$path"
  test "$(stat -c '%u:%a:%h' "$path")" = 0:600:1
  test "$(cat "$path")" = "$content"
done
systemctl is-enabled --quiet "$country"
case "$(systemctl show -p WorkingDirectory --value "$country")" in
  /opt/mnebyvpn-fi-dns-customers-v1|/opt/mnebyvpn-fi-dns-customers-v2-[0-9a-f]*) ;;
  *) false ;;
esac
test "$(systemctl show -p NeedDaemonReload --value "$country")" = no
for previous in mnebyvpn-fi-dns-private.service mnebyvpn-fi-dns-routed.service; do
  if systemctl is-active --quiet "$previous"; then false; fi
done
for dependency in mnebyvpn-fi-sni-egress-guard.service mnebyvpn-fi-sni-routed-v3.service; do
  systemctl is-active --quiet "$dependency"
done
phase=country_start
if systemctl is-failed --quiet "$country"; then systemctl reset-failed "$country"; fi
systemctl start "$country"
phase=signed_controller_and_local_tls
for ((i=0;i<35;i++)); do
  if test "$(ss -H -ltn 'sport = :8853' | awk '{print $4}')" = 127.0.0.1:8853 &&
     test "$(ss -H -ltn 'sport = :18854' | awk '{print $4}')" = 127.0.0.1:18854; then
    systemctl is-active --quiet "$country"
    printf 'FI_DNS_NODE_RESTORE=SIGNED_COUNTRY_READY\n'
    exit 0
  fi
  sleep 1
done
false

set -Eeuo pipefail
export LC_ALL=C
unit_dir=/etc/systemd/system
marker=/root/mnebyvpn-controller/approvals/fi-dns-private.enable
reverse=mnebyvpn-fi-dns-reverse.service
expected_files=(mnebyvpn-fi-dns-meter.service mnebyvpn-fi-dns-publisher.service "$reverse")
phase=identity
trap 'printf "FI_DNS_RU_RESTORE_BLOCKED=%s\n" "$phase" >&2' ERR
test "$(id -u)" = 0
ip -o -4 address show | grep '188\.120\.254\.223/' >/dev/null
phase=existing_approval
test -f "$marker" && test ! -L "$marker"
test "$(stat -c '%u:%a:%h' "$marker")" = 0:600:1
test "$(cat "$marker")" = private-fi-dns-stage-v1
test "$(docker exec mnebyvpn-stage-postgres psql -X -qAt -v ON_ERROR_STOP=1 \
  -U mnebyvpn_stage -d mnebyvpn_stage -c 'SELECT enabled FROM public.fi_dns_meter_gate WHERE singleton;')" = t
phase=approved_units
test "$#" = 3
for unit in "${expected_files[@]}"; do
  case "$(systemctl show -p UnitFileState --value "$unit")" in static|enabled) ;; *) false ;; esac
  path="$unit_dir/$unit"
  test -f "$path" && test ! -L "$path"
  test "$(stat -c %u "$path")" = 0
  test "$(systemctl show -p FragmentPath --value "$unit")" = "$path"
  test -z "$(systemctl show -p DropInPaths --value "$unit")"
  test "$(systemctl show -p NeedDaemonReload --value "$unit")" = no
  test "$(sha256sum "$path" | cut -d ' ' -f1)" = "$1"
  shift
done
phase=release_worker
for unit in "${expected_files[@]}"; do
  if systemctl is-failed --quiet "$unit"; then systemctl reset-failed "$unit"; fi
done
systemctl start "$reverse"
for unit in "${expected_files[@]}"; do
  systemctl is-active --quiet "$unit"
done
phase=boot_link
link="$unit_dir/multi-user.target.wants/$reverse"
if test ! -e "$link" && test ! -L "$link"; then
  systemctl add-wants multi-user.target "$reverse"
fi
test -L "$link" && test "$(readlink -f "$link")" = "$unit_dir/$reverse"
printf 'FI_DNS_RU_RESTORE=ACTIVE_AND_BOOT_LINKED\n'

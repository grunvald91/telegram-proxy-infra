#!/usr/bin/env bash
set -Eeuo pipefail
state="$(cd -- "$(dirname -- "$0")" && pwd -P)"
[[ "$state" =~ ^/tmp/by-personal-dot-e2e\.[a-zA-Z0-9]{8}$ ]]
conf=/etc/mnebydns/personal-sni/nginx.conf
[[ -f "$conf" && ! -L "$conf" ]]
unit="mnebydns-by-restore-${state##*.}"
exec 9>/run/lock/mnebydns-by-sni.lock
flock -w 8 9
write_conf(){
    local source="$1" staged
    staged="$(mktemp /etc/mnebydns/personal-sni/.by-canary.XXXXXXXX)"
    if ! cp -p -- "$source" "$staged" || ! mv -fT -- "$staged" "$conf"; then
        rm -f -- "$staged"; return 1
    fi
}
case "${1:-}" in
  apply)
    port="$2"
    [[ "$port" =~ ^[1-9][0-9]{3,4}$ ]]
    (( port >= 1024 && port <= 65535 ))
    systemctl is-active --quiet mnebydns-personal-sni-stream.service
    iface="$(ip -o -4 addr show | awk '$4 ~ /^89[.]125[.]90[.]101\// {print $2}')"
    [[ "$iface" =~ ^[a-zA-Z0-9._-]+$ ]]
    /usr/sbin/iptables -w 4 -t nat -C PREROUTING -i "$iface" -d 89.125.90.101 -p tcp --dport 853 -j REDIRECT --to-ports 8854
    nginx -t -c "$conf" >/dev/null 2>&1
    cp -p -- "$conf" "$state/original"
    python3 - "$state/original" "$port" > "$state/candidate" <<'PYROUTE'
import pathlib, re, sys
wire=pathlib.Path(sys.argv[1]).read_bytes()
if b'\r' in wire: raise SystemExit(3)
raw=wire.decode('utf-8')
if '[.]by[.]mnebyvpn[.]site' in raw or '.by.mnebyvpn.site' in raw: raise SystemExit(3)
head=list(re.finditer(r'(?m)^([ \t]*)map[ \t]+\$ssl_preread_server_name[ \t]+\$personal_dot_target[ \t]+\{[ \t]*\n',raw))
if len(head)!=1: raise SystemExit(3)
start=head[0].end()
close=re.search(r'(?m)^[ \t]*\}',raw[start:])
if not close: raise SystemExit(3)
block=raw[start:start+close.start()]
default=list(re.finditer(r'(?m)^([ \t]*)default[ \t]+89[.]125[.]90[.]101:853;[ \t]*$',block))
if len(default)!=1 or not re.search(r'10[.]66[.]77[.]2:88[0-9]{2};',block): raise SystemExit(3)
if not re.search(r'(?m)^[ \t]*listen[ \t]+(?:0[.]0[.]0[.]0:)?8854(?:[ \t;])',raw): raise SystemExit(3)
i=start+default[0].start()
line=default[0].group(1)+'"~^[a-z0-9]{12}[.]by[.]mnebyvpn[.]site$" 127.0.0.1:'+sys.argv[2]+';\n'
sys.stdout.write(raw[:i]+line+raw[i:])
PYROUTE
    chmod --reference="$state/original" "$state/candidate"
    chown --reference="$state/original" "$state/candidate"
    nginx -t -c "$state/candidate" >/dev/null 2>&1
    cmp -s "$state/original" "$conf"
    systemd-run --quiet --unit="$unit" --on-active=150s --timer-property=AccuracySec=1s /bin/bash "$state/route.sh" watchdog
    touch "$state/armed"
    write_conf "$state/candidate"
    nginx -s reload -c "$conf" >/dev/null 2>&1
    ;;
  commit)
    root=/var/lib/mnebydns/by-de89-owner-v1
    [[ -f "$state/armed" && -d "$root" && ! -L "$root" ]]
    cmp -s "$state/candidate" "$conf"
    cmp -s "$root/grants.json" "$state/empty.json"
    systemctl is-active --quiet mnebydns-by-dot.service
    systemctl is-active --quiet "$unit.timer"
    test ! -e "$root/legacy-before-by.nginx"
    install -m 600 "$state/original" "$root/legacy-before-by.nginx"
    install -m 600 "$state/candidate" "$root/active-by.nginx"
    systemctl enable mnebydns-by-dot.service >/dev/null 2>&1
    systemctl stop "$unit.timer"
    cmp -s "$state/candidate" "$conf"
    systemctl is-enabled --quiet mnebydns-by-dot.service
    rm -f -- "$state/armed"
    touch "$root/committed"
    echo BY_STABLE_SNI_COMMITTED=true
    ;;
  restore|watchdog)
    [[ -f "$state/armed" ]] || exit 0
    if ! cmp -s "$state/original" "$conf"; then
        cmp -s "$state/candidate" "$conf" || { echo BY_RESTORE_ABORTED_CONFIG_DRIFT; exit 3; }
        nginx -t -c "$state/original" >/dev/null 2>&1
        write_conf "$state/original"
    fi
    # Reload until confirmed even if the backup file is already on disk.
    nginx -s reload -c "$conf" >/dev/null 2>&1
    cmp -s "$state/original" "$conf"
    rm -f -- "$state/armed"
    echo BY_LEGACY_CONFIG_RESTORED=true
    if [[ "$1" == watchdog ]]; then
        systemctl disable --now mnebydns-by-dot.service >/dev/null 2>&1 || true
        rm -rf -- "$state"
    fi
    ;;
  *) exit 2 ;;
esac

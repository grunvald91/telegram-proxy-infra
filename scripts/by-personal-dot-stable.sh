#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
source_file="$1"
label="$2"
[[ "$label" =~ ^[a-z0-9]{12}$ ]]
[[ "$source_file" =~ ^/tmp/by-dot-canary\.[a-zA-Z0-9]{8}/source\.tgz$ ]]
gate="$(dirname "$source_file")"
test -f "$source_file"
test -f "$source_file.route"
test ! -L "$source_file"
test ! -L "$source_file.route"
[[ "$(stat -c '%u:%a' "$gate")" == 0:700 ]]
test "$(uname -m)" = x86_64
port=18857
root=/var/lib/mnebydns/by-de89-owner-v1
cert=/var/lib/mnebydns/by-country-issued-v1
service=mnebydns-by-dot
unit=/etc/systemd/system/"$service".service
exec 8>/run/lock/mnebydns-by-install.lock
flock -w 8 8
test ! -e "$root"
test ! -L "$root"
test ! -e "$unit"
test ! -L "$unit"
test -f "$cert/fullchain.pem"
test ! -L "$cert/fullchain.pem"
test -f "$cert/privkey.pem"
test ! -L "$cert/privkey.pem"
listeners="$(ss -H -ltn)"
if awk '{print $4}' <<<"$listeners" | grep -Eq ":$port$"; then
    echo BY_STABLE_PORT_BUSY; exit 3
fi
if getent passwd "$service" >/dev/null; then
    [[ "$(getent passwd "$service" | cut -d: -f6-7)" == '/nonexistent:/usr/sbin/nologin' ]]
else
    useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin "$service"
fi
test "$(id -u "$service")" -ne 0
test "$(id -Gn "$service")" = "$service"
tmp="$(mktemp -d /tmp/by-personal-dot-e2e.XXXXXXXX)"
next="$(mktemp -d /var/lib/mnebydns/.by-de89-owner.XXXXXXXX)"
made_root=no
made_unit=no
committed=no
cleanup() {
    local rc=$?
    if [[ "$committed" != yes && -f "$tmp/armed" ]]; then
        if ! bash "$tmp/route.sh" restore; then
            echo BY_STABLE_RESTORE_PENDING_WATCHDOG
            return 3
        fi
    fi
    systemctl stop "mnebydns-by-restore-${tmp##*.}.timer" >/dev/null 2>&1 || true
    if [[ "$committed" != yes && "$made_unit" == yes ]]; then
        systemctl disable --now "$service" >/dev/null 2>&1 || true
        rm -f -- "$unit"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [[ "$committed" != yes && "$made_root" == yes ]]; then rm -rf -- "$root"; fi
    rm -rf -- "$tmp" "$next"
    return "$rc"
}
trap cleanup EXIT
install -m 700 "$source_file.route" "$tmp/route.sh"
printf '[]\n' > "$tmp/empty.json"
chmod 755 "$next"
install -d -m 755 "$next/source"
tar --extract --gzip --directory "$next/source" --no-same-owner --no-same-permissions -f "$source_file"
chmod -R a+rX "$next/source"
"$next/source/.by-node22" --version | grep -Fxq v22.16.0
# Stable owner pilot covers only the three previously demonstrated Google/YouTube rules.
printf '["*.googlevideo.com","www.youtube.com","youtubei.googleapis.com"]\n' > "$next/policy.json"
chmod 644 "$next/policy.json"
policy="$(sha256sum "$next/policy.json" | awk '{print $1}')"
install -m 640 -g "$service" "$tmp/empty.json" "$next/grants.json"
cat > "$next/start" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
export MNEBYDNS_BY_TLS_KEY_FILE="$CREDENTIALS_DIRECTORY/by-key"
exec /var/lib/mnebydns/by-de89-owner-v1/source/.by-node22 --experimental-strip-types \
  /var/lib/mnebydns/by-de89-owner-v1/source/apps/service/src/belarus-personal-dot-pilot.ts
SH
chmod 755 "$next/start"
install -m 644 "$cert/fullchain.pem" "$next/cert.pem"
test ! -e "$root"
mv -T -- "$next" "$root"
made_root=yes
cat > "$tmp/service.new" <<UNIT
[Unit]
Description=Separate owner BY Smart DNS loopback backend
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=$service
Group=$service
WorkingDirectory=$root/source
ExecStart=$root/start
LoadCredential=by-key:$cert/privkey.pem
Environment=MNEBYVPN_ENV=production
Environment=MNEBYDNS_BY_PILOT_ENABLED=yes
Environment=MNEBYDNS_BY_PRIVATE_PORT=$port
Environment=MNEBYDNS_BY_TLS_CERT_FILE=$root/cert.pem
Environment=MNEBYDNS_BY_VERIFIED_INGRESS_IPV4=89.125.90.101
Environment=MNEBYDNS_BY_ORIGIN_DOT_IPV4=9.9.9.9
Environment=MNEBYDNS_BY_ORIGIN_DOT_TLS_NAME=dns.quad9.net
Environment=MNEBYDNS_BY_ROUTE_POLICY_FILE=$root/policy.json
Environment=MNEBYDNS_BY_ROUTE_POLICY_SHA256=$policy
Environment=MNEBYDNS_BY_GRANT_FILE=$root/grants.json
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX
CapabilityBoundingSet=
TasksMax=64
MemoryMax=128M

[Install]
WantedBy=multi-user.target
UNIT
# Noclobber prevents an unrelated unit from being overwritten, including on retry.
( set -o noclobber; cat "$tmp/service.new" > "$unit" )
made_unit=yes
chmod 644 "$unit"
systemd-analyze verify "$unit" >/dev/null 2>&1
systemctl daemon-reload
systemctl start "$service"
python3 - "$root" "$label" "$service" "$port" <<'PYSTABLE'
import grp,hashlib,json,os,pathlib,socket,ssl,sys,time
root=pathlib.Path(sys.argv[1])
label=sys.argv[2]
gid=grp.getgrnam(sys.argv[3]).gr_gid
port=int(sys.argv[4])
p=root/'grant.pending'
d=hashlib.sha256(b'MNEBYVPN_BY_PERSONAL_DOT_V1\0'+label.encode()).hexdigest()
t=time.time_ns()//1_000_000
p.write_text(json.dumps([{'digest':d,'issuedAt':t,'expiresAt':t+120_000}]))
os.chown(p,0,gid);p.chmod(0o640)
p.replace(root/'grants.json')
for _ in range(25):
 try:
  with socket.create_connection(('127.0.0.1',port),timeout=2) as raw:
   with ssl.create_default_context().wrap_socket(raw,server_hostname=label+'.by.mnebyvpn.site'):
    break
 except OSError:
  time.sleep(.4)
else:
 sys.exit('BY_STABLE_PRIVATE_TLS_NOT_READY')
PYSTABLE
bash "$tmp/route.sh" apply "$port"
echo BY_STABLE_WINDOW_READY=true
wait_gate(){
    local file="$1"
    for _ in {1..35}; do
        if [[ -f "$gate/$file" && ! -L "$gate/$file" ]]; then return 0; fi
        sleep 1
    done
    echo "BY_STABLE_GATE_TIMEOUT=$file"
    return 3
}
wait_gate revoked
install -m 640 -g "$service" "$tmp/empty.json" "$root/grant.pending"
mv -fT -- "$root/grant.pending" "$root/grants.json"
echo BY_STABLE_GRANT_REVOKED=true
wait_gate commit
bash "$tmp/route.sh" commit
committed=yes
echo BY_STABLE_SERVICE_READY_WITH_NO_GRANTS=true

#!/usr/bin/env bash
# DE public website only. Run as root on the pinned DE89 host.
set -Eeuo pipefail
umask 077
BASE=/opt/mnebyvpn-web-relocated
UNIT=mnebyvpn-web-relocated.service
CANARY=mnebyvpn-web-offline-canary.service
ROOT="$BASE/rootfs"
SHA="${1:?target SHA}"
OLD="${2:?expected currently active SHA}"
MODE="${3:?prepare, finalize or rollback}"
[[ $SHA =~ ^[0-9a-f]{40}$ && $OLD =~ ^[0-9a-f]{40}$ ]]
[[ "$MODE" == prepare || "$MODE" == finalize || "$MODE" == rollback ]]
[[ $(id -u) == 0 ]]
[[ -d $ROOT && ! -L $ROOT ]]
[[ $(cat "$BASE/active_sha") == "$OLD" ]]
[[ $SHA != "$OLD" ]]
test -s "$BASE/private/web.env"
[[ $(stat -c %a "$BASE/private/web.env") == 600 ]]
exec 9>/run/lock/mnebyvpn-de-web-deploy.lock
flock -n 9
[[ $(cat "$BASE/active_sha") == "$OLD" ]]
PENDING="$BASE/pending_de_release"
WATCHDOG="mnebyvpn-de-pending-rollback-$SHA.timer"
PREVIOUS="$BASE/previous-$OLD"
if [[ "$MODE" != prepare ]]; then
  [[ -f "$PENDING" && $(cat "$PENDING") == "$OLD $SHA" ]]
  [[ -d "$PREVIOUS" && ! -L "$PREVIOUS" && -d "$ROOT" && ! -L "$ROOT" ]]
  if [[ "$MODE" == finalize ]]; then
    systemctl is-active --quiet "$UNIT"
    printf '%s\n' "$SHA" > "$BASE/.active_sha.new"
    chmod 644 "$BASE/.active_sha.new"
    mv -f "$BASE/.active_sha.new" "$BASE/active_sha"
    rm -f "$PENDING"
    systemctl stop "$WATCHDOG" || true
    echo 'DE_PUBLIC_PROMOTION=PASS'
    exit 0
  fi
  FAILED="$BASE/failed-$SHA"
  [[ ! -e "$FAILED" ]]
  systemctl stop "$UNIT"
  mv "$ROOT" "$FAILED"
  mv "$PREVIOUS" "$ROOT"
  if ! systemctl start "$UNIT"; then echo 'CRITICAL: external rollback start failed'; exit 3; fi
  for i in $(seq 1 25); do
    if [[ $(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --resolve mnebyvpn.site:443:127.0.0.1 https://mnebyvpn.site/) == 200 ]]; then
      rm -f "$PENDING"
      systemctl stop "$WATCHDOG" || true
      echo 'DE_EXTERNAL_ROLLBACK=PASS'
      exit 0
    fi
    sleep 1
  done
  echo 'CRITICAL: external rollback health failed'; exit 3
fi
[[ ! -e "$PENDING" ]]
ARCHIVE="${4:?rootfs archive}"
DIGEST="${5:?archive sha256}"
[[ $DIGEST =~ ^[0-9a-f]{64}$ ]]
systemctl is-active --quiet "$UNIT"
systemctl is-active --quiet mnebyvpn-web-relocated-tunnel.service
[[ $(systemctl show "$UNIT" -p RootDirectory --value) == "$ROOT" ]]
[[ $(systemctl show "$UNIT" -p User --value) == mnebyweb-app ]]
! systemctl is-active --quiet "$CANARY"
[[ $(sha256sum "$ARCHIVE" | cut -d' ' -f1) == "$DIGEST" ]]
# We need one complete candidate and preserve the previous rootfs.
[[ $(df -Pk "$BASE" | awk 'END{print $4}') -gt 1048576 ]]
[[ $(awk '/MemAvailable:/{print $2}' /proc/meminfo) -gt 400000 ]]
CANDIDATE="$BASE/candidate-$SHA"
[[ ! -e "$CANDIDATE" && ! -e "$PREVIOUS" ]]
mkdir -m 755 "$CANDIDATE"
finished=no
cutover_started=no
probe() {
  local host="$1" path="$2" code="$3"
  [[ $(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$host:443:127.0.0.1" "https://$host$path") == "$code" ]]
}
public_probes() {
  probe mnebyvpn.site / 200 &&
  probe www.mnebyvpn.site / 301 &&
  probe mnebyvpn.site /api/plans 200 &&
  probe mnebyvpn.site /api/auth/options 200 &&
  probe mnebyvpn.site /neo.css 200 &&
  probe mnebyvpn.site /robots.txt 200 &&
  probe mnebyvpn.site /sitemap.xml 200
}
cleanup() {
  rc=$?
  trap - EXIT
  systemctl stop "$CANARY" >/dev/null 2>&1 || true
  if [[ $finished != yes ]]; then
    # Recovery covers failure after either rename, including restart/probe.
    if [[ -d "$PREVIOUS" ]]; then
      systemctl stop "$UNIT" || true
      if [[ -d "$ROOT" ]]; then mv "$ROOT" "$BASE/failed-$SHA"; fi
      mv "$PREVIOUS" "$ROOT"
      if ! systemctl start "$UNIT"; then echo 'CRITICAL: rollback start failed'; exit 3; fi
      for i in $(seq 1 25); do public_probes && { rm -f "$PENDING"; systemctl stop "$WATCHDOG" || true; echo 'DE_ROLLBACK=PASS'; exit 2; }; sleep 1; done
      echo 'CRITICAL: rollback health failed'; exit 3
    fi
    if [[ $cutover_started == yes ]]; then systemctl start "$UNIT" || { echo 'CRITICAL: restart of original release failed'; exit 3; }; fi
    if [[ -d "$CANDIDATE" ]]; then rm -rf -- "$CANDIDATE"; fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 143' TERM HUP INT
# Tar originates from exact green GitHub checkout, immutable docker export.
tar -xzf "$ARCHIVE" --numeric-owner -C "$CANDIDATE"
test -x "$CANDIDATE/usr/local/bin/node"
test -s "$CANDIDATE/srv/mnebyvpn/apps/web/src/server.ts"
for n in etc/resolv.conf etc/hosts; do
  if [[ -L "$CANDIDATE/$n" ]]; then rm -- "$CANDIDATE/$n"; fi
  touch "$CANDIDATE/$n"
done
# Canary NEVER receives production keys or network. Source startup runs
# DELETE and background timers; loopback is isolated in a private netns.
systemd-run --quiet --unit="$CANARY" --property="RootDirectory=$CANDIDATE" \
  --property=WorkingDirectory=/srv/mnebyvpn --property=User=mnebyweb-app \
  --property=Group=mnebyweb-app --property=PrivateNetwork=yes \
  --property=PrivateTmp=yes --property=MountAPIVFS=yes --property=MemoryMax=300M \
  --property=CPUQuota=40% --property=ProtectSystem=strict --property=NoNewPrivileges=yes \
  --setenv=NODE_ENV=production --setenv=MNEBYVPN_ENV=offline-test \
  --setenv=WEB_BASE_URL=http://127.0.0.1:18792 --setenv=WEB_PORT=18792 \
  --setenv=DATABASE_URL=postgresql://offline:offline@127.0.0.1:55433/offline \
  --setenv=WEB_SESSION_SECRET=offline-only-not-a-real-secret-000000000000 \
  /usr/local/bin/node --experimental-strip-types apps/web/src/server.ts
canary_probe() {
  local pid
  pid=$(systemctl show "$CANARY" -p MainPID --value)
  [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
  [[ $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/1/ns/net)" ]] || return 1
  [[ $(nsenter -t "$pid" -n curl -sS -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:18792$1") == "$2" ]]
}
ok=no
for i in $(seq 1 25); do if canary_probe /healthz 200; then ok=yes; break; fi; sleep 1; done
[[ $ok == yes ]]
for p in / /neo.css /robots.txt /sitemap.xml /api/auth/options; do canary_probe "$p" 200; done
canary_probe /readyz 503
systemctl stop "$CANARY"
echo 'DE_ISOLATED_CANARY=PASS'
# Before cutover, confirm previous release reachable. Do not start a
# parallel process with real environment or run migrations here.
catalog_flags() {
  curl -fsS --max-time 10 http://127.0.0.1:8792/api/plans |
    python3 -c 'import json,sys; p=json.load(sys.stdin); keys=("checkoutEnabled","loginEnabled","emailLoginEnabled"); assert all(isinstance(p[x],bool) for x in keys); print(json.dumps([p[x] for x in keys]))'
}
public_probes
old_flags="$(catalog_flags)"
cutover_started=yes
systemctl stop "$UNIT"
mv "$ROOT" "$PREVIOUS"
mv "$CANDIDATE" "$ROOT"
systemctl start "$UNIT"
ok=no
for i in $(seq 1 25); do if public_probes; then ok=yes; break; fi; sleep 1; done
[[ $ok == yes ]]
# Validate catalog JSON rather than only HTTP and preserve the prior flags.
[[ $(catalog_flags) == "$old_flags" ]]
# Only after all checks mark release live; retain previous directory for recovery.
printf '%s %s\n' "$OLD" "$SHA" > "$BASE/.pending_de_release.new"
mv -f "$BASE/.pending_de_release.new" "$PENDING"
# If runner dies, an on-host timer independently restores the old release.
# The upload directory is kept while pending. No new deploy can enter.
SELF="$(realpath "$0")"
systemd-run --quiet --unit="${WATCHDOG%.timer}" --on-active=5min --timer-property=AccuracySec=5s /bin/bash "$SELF" "$SHA" "$OLD" rollback
finished=yes
echo 'DE_PUBLIC_PENDING_EXTERNAL=PASS'

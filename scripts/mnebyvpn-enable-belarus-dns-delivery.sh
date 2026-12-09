#!/usr/bin/env bash
# Called only after the external paid Germany/Finland canary and green main CI.
set -Eeuo pipefail
umask 077
stage="$1"
sha="$2"
key=MNEBYDNS_BY_CUSTOMER_ISSUANCE_ENABLED
root=/opt/mnebyvpn
web="$root/public/web.env"
bot="$root/bot/web.env"
[[ "$(id -u)" == 0 && "$sha" =~ ^[a-f0-9]{40}$ && "$stage" =~ ^/run/by-dns-delivery-[0-9]+-[0-9]+$ ]]
ip -o -4 addr show | grep '188\.120\.254\.223/' >/dev/null
exec 8>/run/lock/mnebyvpn-by-dns-delivery.lock
flock -w 30 8
for file in "$web" "$bot"; do
  test -f "$file" && test ! -L "$file"
  test "$(stat -c '%u:%a:%h' "$file")" = 0:600:1
done
grep -Fx WEB_PERSONAL_DNS_APPLE_ENABLED=yes "$web" >/dev/null
grep -Fx WEB_PERSONAL_DNS_DOT_E2E_VERIFIED=yes "$web" >/dev/null
grep -Fx MNEBYDNS_PERSONAL_DOT_ENABLED=yes "$bot" >/dev/null
grep -Fx MNEBYDNS_REGIONAL_DOT_ENABLED=yes "$bot" >/dev/null
systemctl is-active --quiet mnebyvpn-by-de-dns-meter.service
psql() {
  docker exec -i mnebyvpn-stage-postgres psql -XqAt -v ON_ERROR_STOP=1 \
    -U mnebyvpn_stage -d mnebyvpn_stage "$@"
}
test "$(psql -c "SELECT (to_regprocedure('public.belarus_de_dns_meter(text,text,uuid)') IS NOT NULL AND \
 to_regprocedure('public.telegram_belarus_dns_paid(bigint)') IS NOT NULL AND \
 to_regprocedure('public.website_belarus_dns_paid(text,uuid)') IS NOT NULL)::text;")" = true
# The edge rollout installs this reviewed migration before it can run the
# shared-quota canary. Register the installed revision before ordinary staging.
psql -c "INSERT INTO deployment_schema_migrations(file_name)
 VALUES('0160_belarus_de_dns_meter.sql') ON CONFLICT DO NOTHING;"
if ! docker image inspect "mnebyvpn-stage-web:$sha" >/dev/null 2>&1 ||
   test "$(cat "$root/staging/active_sha")" != "$sha"; then
  bash "$stage/mnebyvpn-stage-install.sh" "$stage/source.tar.gz" "$sha"
fi
test "$(cat "$root/staging/active_sha")" = "$sha"
grep -Fq "$key" "$root/releases/$sha/apps/web/src/server.ts"
grep -Fq "$key" "$root/releases/$sha/apps/service/src/telegram-cabinet-server.ts"

cp -p "$web" "$stage/public.before"
cp -p "$bot" "$stage/bot.before"
changed_web=no
changed_bot=no
committed=no
replace_file() {
  local data="$1" path="$2" temp
  temp="$(mktemp "$(dirname "$path")/.by-delivery.XXXXXXXX")"
  install -m 600 -o root -g root "$data" "$temp"
  mv -fT -- "$temp" "$path"
}
recover() {
  if [[ "$committed" == yes ]]; then return; fi
  set +e
  replace_file "$stage/public.before" "$web"
  replace_file "$stage/bot.before" "$bot"
  if [[ "$changed_web" == yes ]]; then bash "$stage/mnebyvpn-auto-web-promote.sh" "$sha" >/dev/null; fi
  if [[ "$changed_bot" == yes ]]; then bash "$stage/mnebyvpn-main-bot-promote.sh" "$sha" >/dev/null; fi
  echo 'BY_DNS_DELIVERY=ROLLED_BACK_CONFIGURATION'
}
trap recover EXIT
for channel in public bot; do
  awk -F= -v key="$key" '$1!=key' "$stage/$channel.before" > "$stage/$channel.after"
  printf '%s=yes\n' "$key" >> "$stage/$channel.after"
done
replace_file "$stage/public.after" "$web"
replace_file "$stage/bot.after" "$bot"
changed_web=yes
bash "$stage/mnebyvpn-auto-web-promote.sh" "$sha"
changed_bot=yes
bash "$stage/mnebyvpn-main-bot-promote.sh" "$sha"
for container in mnebyvpn-public-web mnebyvpn-bot-info; do
  test "$(docker inspect -f '{{.State.Running}} {{.Config.Image}}' "$container")" = "true mnebyvpn-stage-web:$sha"
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$container" | grep -Fx "$key=yes" >/dev/null
done
committed=yes
echo 'BY_DNS_DELIVERY=WEBSITE_AND_TELEGRAM_ENABLED'

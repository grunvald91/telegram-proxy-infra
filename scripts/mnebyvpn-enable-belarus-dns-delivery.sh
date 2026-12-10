#!/usr/bin/env bash
# Called only after the external paid Germany/Finland canary and green main CI.
set -Eeuo pipefail
umask 077
phase=controller_config
trap 'printf "BY_DNS_DELIVERY_BLOCKED=%s\n" "$phase" >&2' ERR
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
for channel in public bot; do
  phase=controller_config_$channel
  file="$root/$channel/web.env"
  test -f "$file" && test ! -L "$file"
  read -r owner mode < <(stat -c '%u %a' "$file")
  [[ "$owner" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]]
  (( (8#$mode & 0022) == 0 ))
done
check_enabled() {
  local channel="$1" container="$2" setting="$3"
  phase=baseline_$setting
  if grep -Fx "$setting=yes" "$root/$channel/web.env" >/dev/null; then return; fi
  # The standard deploy can load additional env files. Accept a gate
  # already present in the running deployment without exposing its env.
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$container" |
    grep -Fx "$setting=yes" >/dev/null
}
check_enabled public mnebyvpn-public-web WEB_PERSONAL_DNS_APPLE_ENABLED
check_enabled public mnebyvpn-public-web WEB_PERSONAL_DNS_DOT_E2E_VERIFIED
# The owner requested public paid delivery in the bot as well as on the
# website. The node proof covers the paid aliases. Use the existing paid
# Personal DNS cabinet to deliver the matching profiles.
phase=bot_worker_environment
if [[ -f "$root/bot/worker.env" ]]; then
  ! grep -E '^(MNEBYDNS_(PERSONAL_DOT|REGIONAL_DOT|BY_CUSTOMER_ISSUANCE)_ENABLED)=.*' "$root/bot/worker.env" |
    grep -vE '=yes$' >/dev/null
fi
phase=private_meter_service
systemctl is-active --quiet mnebyvpn-by-de-dns-meter.service
echo 'BY_DNS_DELIVERY_PREFLIGHT=CONFIG_AND_METER_VERIFIED'

psql() {
  docker exec -i mnebyvpn-stage-postgres psql -XqAt -v ON_ERROR_STOP=1 \
    -U mnebyvpn_stage -d mnebyvpn_stage "$@"
}
phase=installed_meter_functions
test "$(psql -c "SELECT (to_regprocedure('public.belarus_de_dns_meter(text,text,uuid)') IS NOT NULL AND \
 to_regprocedure('public.telegram_belarus_dns_paid(bigint)') IS NOT NULL AND \
 to_regprocedure('public.website_belarus_dns_paid(text,uuid)') IS NOT NULL)::text;")" = true
# The edge rollout installs this reviewed migration before it can run the
# shared-quota canary. Register the installed revision before ordinary staging.
psql -c "INSERT INTO deployment_schema_migrations(file_name)
 VALUES('0160_belarus_de_dns_meter.sql') ON CONFLICT DO NOTHING;"
phase=stage_image
if ! docker image inspect "mnebyvpn-stage-web:$sha" >/dev/null 2>&1 ||
   test "$(cat "$root/staging/active_sha")" != "$sha"; then
  bash "$stage/mnebyvpn-stage-install.sh" "$stage/source.tar.gz" "$sha"
fi
test "$(cat "$root/staging/active_sha")" = "$sha"
grep -Fq "$key" "$root/releases/$sha/apps/web/src/server.ts"
grep -Fq "$key" "$root/releases/$sha/apps/service/src/telegram-cabinet-server.ts"

phase=promote_configuration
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
awk -F= -v key="$key" '$1!=key' "$stage/public.before" > "$stage/public.after"
printf '%s=yes\n' "$key" >> "$stage/public.after"
awk -F= -v key="$key" '$1!=key && $1!="MNEBYDNS_PERSONAL_DOT_ENABLED" && $1!="MNEBYDNS_REGIONAL_DOT_ENABLED"' \
  "$stage/bot.before" > "$stage/bot.after"
printf '%s\n' "$key=yes" MNEBYDNS_PERSONAL_DOT_ENABLED=yes MNEBYDNS_REGIONAL_DOT_ENABLED=yes >> "$stage/bot.after"
replace_file "$stage/public.after" "$web"
replace_file "$stage/bot.after" "$bot"
phase=website_canary
changed_web=yes
bash "$stage/mnebyvpn-auto-web-promote.sh" "$sha"
phase=bot_canary
changed_bot=yes
bash "$stage/mnebyvpn-main-bot-promote.sh" "$sha"
phase=verify_delivery
for container in mnebyvpn-public-web mnebyvpn-bot-info; do
  test "$(docker inspect -f '{{.State.Running}} {{.Config.Image}}' "$container")" = "true mnebyvpn-stage-web:$sha"
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$container" | grep -Fx "$key=yes" >/dev/null
done
for setting in MNEBYDNS_PERSONAL_DOT_ENABLED MNEBYDNS_REGIONAL_DOT_ENABLED; do
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' mnebyvpn-bot-info | grep -Fx "$setting=yes" >/dev/null
done
committed=yes
echo 'BY_DNS_DELIVERY=WEBSITE_AND_TELEGRAM_ENABLED'

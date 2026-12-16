#!/usr/bin/env bash
# Monitor only: no grants, node quarantine, or change to VPN customer access.
set -euo pipefail
umask 077
state_dir=/var/lib/mnebyvpn-fi-health
install -d -m 0700 "$state_dir"
exec 9>"$state_dir/lock"
flock -n 9 || exit 0
previous=unknown
[[ ! -f "$state_dir/state" ]] || read -r previous < "$state_dir/state"
state=unavailable
if proof=$(timeout 10 docker exec mnebyvpn-stage-postgres psql -X -qAt -v ON_ERROR_STOP=1 -U mnebyvpn_stage -d mnebyvpn_stage -c "
SELECT CASE WHEN state='verified' AND verified_at > clock_timestamp()-interval '1 hour' AND verified_at <= clock_timestamp()+interval '30 seconds' THEN 'healthy' ELSE 'stale' END
FROM public.vpn_awg_node_pools WHERE node_id='fi-test-01';
" 2>/dev/null); then
  case "$proof" in healthy|stale) state="$proof";; esac
fi
echo "FI_AWG_MONITOR_STATE=$state"
if [[ "$state" == "$previous" && "${1:-}" != --test-notice ]]; then exit 0; fi
if [[ "$state" != healthy || "$previous" != unknown || "${1:-}" == --test-notice ]]; then
  message=''
  case "$state" in
    healthy) message='✅ Мне бы VPN: проверка Финляндии в норме.';;
    stale) message='⚠️ Мне бы VPN: нет свежей успешной проверки Финляндии за последний час.';;
    unavailable) message='⚠️ Мне бы VPN: не удалось прочитать статус проверки Финляндии.';;
  esac
  [[ "${1:-}" != --test-notice ]] || message="Проверка уведомлений. $message"
  docker exec mnebyvpn-public-web node --input-type=module -e '
    const token=process.env.TELEGRAM_TOKEN_BOT??"";
    const operator=Number(process.env.SUPPORT_TELEGRAM_OPERATOR_ID??"");
    if(!/^[0-9]{5,20}:[A-Za-z0-9_-]{25,}$/.test(token)||!Number.isSafeInteger(operator)||operator<=0)process.exit(2);
    try {
      const verify=await fetch("https://api.telegram.org/bot"+token+"/getChat",{method:"POST",signal:AbortSignal.timeout(6000),headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:operator})});
      const chat=await verify.json();
      if(!verify.ok||chat?.ok!==true||chat.result?.type!=="private"||chat.result?.id!==operator)process.exit(3);
      const response=await fetch("https://api.telegram.org/bot"+token+"/sendMessage",{
        method:"POST",signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
        body:JSON.stringify({chat_id:operator,text:process.argv[1]})
      });
      const result=await response.json();
      if(!response.ok||result?.ok!==true||result.result?.chat?.type!=="private"||result.result?.chat?.id!==operator)process.exit(3);
      console.log("FI_AWG_MONITOR_TELEGRAM=DELIVERED");
    } catch { process.exit(3); }
  ' "$message"
fi
printf '%s\n' "$state" > "$state_dir/state.tmp"
mv -f -- "$state_dir/state.tmp" "$state_dir/state"

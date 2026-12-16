#!/usr/bin/env bash
# Manually promote exactly the pre-staged unified account release. Never mutate billing or DNS.
set -Eeuo pipefail
umask 077
root=/opt/mnebyvpn
src=${1:?expected source SHA}
cutoff=${2:?UTC notice cutoff}
[[ $src =~ ^[0-9a-f]{40}$ ]]
test "$(id -u)" -eq 0
test "$(cat "$root/staging/active_sha")" = "$src"
image=$(docker image inspect -f '{{.Id}}' "mnebyvpn-stage-web:$src")
test -n "$image"
stage=$(cd "$(dirname "$0")" && pwd)
exec 9>/run/lock/mnebyvpn-unified-account-channels.lock
flock -w 30 9
docker exec mnebyvpn-stage-postgres psql -X -qAt -v ON_ERROR_STOP=1 -U mnebyvpn_stage -d mnebyvpn_stage -c "
  SELECT (to_regclass('public.mnebyvpn_account_pairs') IS NOT NULL AND
          to_regprocedure('public.mnebyvpn_merge_accounts(uuid,uuid)') IS NOT NULL AND
          to_regprocedure('public.mnebyvpn_purchase_notice_pair(uuid)') IS NOT NULL)::text
" | grep -Fxq true
cutoff_env="$root/bot/purchase-notices-cutover.env"
if [[ -f "$cutoff_env" ]]; then
  test ! -L "$cutoff_env"
  test "$(stat -c '%u:%a' "$cutoff_env")" = '0:600'
  existing_cutoff=$(sed -n 's/^MNEBYVPN_ACCOUNT_NOTICE_SINCE=//p' "$cutoff_env")
  if [[ "$cutoff" == AUTO ]]; then cutoff="$existing_cutoff"; fi
  test "$cutoff" = "$existing_cutoff"
else
  if [[ "$cutoff" == AUTO ]]; then cutoff=$(date -u +%Y-%m-%dT%H:%M:%SZ); fi
  (( $(date -u -d "$cutoff" +%s) <= $(date -u +%s) + 60 ))
  (( $(date -u -d "$cutoff" +%s) >= $(date -u +%s) - 86400 ))
fi
[[ $cutoff =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]
[[ $(date -u -d "$cutoff" +%Y-%m-%dT%H:%M:%SZ) == "$cutoff" ]]
python3 - "$root" "$cutoff" <<'PY'
import os, stat, sys, tempfile
from pathlib import Path
root, cutoff = Path(sys.argv[1]), sys.argv[2].encode()
values = {
    root/'public/web.env': b'MNEBYVPN_ACCOUNT_LINKING_ENABLED=yes',
    root/'bot/web.env': b'MNEBYVPN_ACCOUNT_LINKING_ENABLED=yes',
    root/'bot/purchase-notices-cutover.env': b'MNEBYVPN_ACCOUNT_NOTICE_SINCE='+cutoff
}
def strict(p):
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
        raise SystemExit('Existing environment must be a protected root-owned regular file')
    return st
pending={}
for p,new in values.items():
    if p.exists() or p.is_symlink():
        st = strict(p)
        raw = p.read_bytes()
    elif p.name=='purchase-notices-cutover.env':
        st,raw=None,b''
    else: raise SystemExit('Production environment file missing')
    key=new.split(b'=',1)[0]+b'='
    hits=[line for line in raw.splitlines() if line.startswith(key)]
    if not hits:
        if p.name=='purchase-notices-cutover.env' and raw: raise SystemExit('Unknown notice config')
        pending[p]=((raw+b'\n' if raw and not raw.endswith(b'\n') else raw)+new+b'\n',st)
    elif hits != [new]:
        raise SystemExit('Existing feature setting differs; refusing override or cutoff advance')
for p,(raw,st) in pending.items():
    fd,tmp=tempfile.mkstemp(prefix='.'+p.name+'.',dir=p.parent)
    try:
        os.fchmod(fd,0o600 if st is None else stat.S_IMODE(st.st_mode))
        os.fchown(fd,0,0 if st is None else st.st_gid)
        with os.fdopen(fd,'wb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
PY
# Original canaries/rollback retain existing live containers on a local failure.
# Do not remove feature-reader flags on failure: pairs may already exist.
# To pause new linking, deploy the supported initiation-only switch.
bash "$stage/mnebyvpn-main-bot-promote.sh" "$src"
bash "$stage/mnebyvpn-auto-web-promote.sh" "$src"
bash "$stage/mnebyvpn-purchase-notices-promote.sh" "$src"
for name in mnebyvpn-public-web mnebyvpn-bot-info mnebyvpn-purchase-notices; do
  test "$(docker inspect -f '{{.State.Running}} {{.Image}}' "$name")" = "true $image"
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$name" |
    grep -Fx 'MNEBYVPN_ACCOUNT_LINKING_ENABLED=yes' >/dev/null
done
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' mnebyvpn-purchase-notices |
  grep -Fx "MNEBYVPN_ACCOUNT_NOTICE_SINCE=$cutoff" >/dev/null
test "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8792/healthz)" = 200
test "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8793/readyz)" = 200
echo 'Unified-account web, Telegram and notice processes healthy on the exact reviewed image.'

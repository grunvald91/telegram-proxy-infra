#!/usr/bin/env bash
# Stage the running web component on DE89. Preserve RU database and bot.
set -Eeuo pipefail
umask 077
: "${RU_PASSWORD:?}" "${DE_PASSWORD:?}"
[[ "${GITHUB_REF:-}" == refs/heads/ops/mnebyvpn-web-relocation-20261230 ]]
root="$GITHUB_WORKSPACE"
known="$root/ops/mnebydns-owner-ssh-known_hosts"
base=/opt/mnebyvpn-web-relocated
target=89.125.90.101
source=188.120.254.223
opts=(-o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known" -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o ConnectTimeout=12 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o LogLevel=ERROR)
de(){ SSHPASS="$DE_PASSWORD" sshpass -e ssh -T "${opts[@]}" "root@$target" "$@"; }
ru_direct(){ SSHPASS="$RU_PASSWORD" sshpass -e ssh -T "${opts[@]}" "root@$source" "$@"; }
# Independent alternate SSH transport only to the same pinned source, through owned DE.
export DE_PASSWORD known target
cat > "$RUNNER_TEMP/reloc-jump.sh" <<'JUMP'
#!/usr/bin/env bash
set -Eeuo pipefail
export SSHPASS="$DE_PASSWORD"
exec sshpass -e ssh -T -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known" -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o ConnectTimeout=10 -o LogLevel=ERROR -W "$1:22" "root@$target"
JUMP
chmod 700 "$RUNNER_TEMP/reloc-jump.sh"
mode=direct
if ! ru_direct true; then
  mode=jump-private
  if ! SSHPASS="$RU_PASSWORD" sshpass -e ssh -T "${opts[@]}" -o "ProxyCommand=$RUNNER_TEMP/reloc-jump.sh 10.66.77.2" "root@$source" true; then
    mode=jump-public
    SSHPASS="$RU_PASSWORD" sshpass -e ssh -T "${opts[@]}" -o "ProxyCommand=$RUNNER_TEMP/reloc-jump.sh $source" "root@$source" true
  fi
fi
ru(){
  if [[ "$mode" == direct ]]; then ru_direct "$@";
  else
    local h="$source"
    [[ "$mode" != jump-private ]] || h=10.66.77.2
    SSHPASS="$RU_PASSWORD" sshpass -e ssh -T "${opts[@]}" -o "ProxyCommand=$RUNNER_TEMP/reloc-jump.sh $h" "root@$source" "$@"
  fi
}
echo "SOURCE_SSH_TRANSPORT=$mode"
# Read current source and abort on changed app.
sha=$(ru 'cat /opt/mnebyvpn/public/active_sha')
[[ "$sha" == 8547c6eacd5d161e0830f9346da0c2af7f889311 ]]
test "$(ru "docker inspect -f '{{.State.Status}} {{.Config.Image}}' mnebyvpn-public-web")" = "running mnebyvpn-stage-web:$sha"
ru 'test "$(curl -fsS -o /dev/null -w "%{http_code}" --max-time 5 http://127.0.0.1:8792/healthz)" = 200
test -s /etc/letsencrypt/live/mnebyvpn.site/fullchain.pem
test -s /etc/letsencrypt/live/mnebyvpn.site/privkey.pem
openssl x509 -in /etc/letsencrypt/live/mnebyvpn.site/fullchain.pem -checkend 86400 -noout >/dev/null
test -s /etc/nginx/sites-available/mnebyvpn-tls.conf
test "$(ss -H -lnt | grep -c "127.0.0.1:55433 ")" -eq 1'
# Allocate isolated target; never overwrite existing deployment.
de 'set -Eeuo pipefail; umask 077
test ! -e /opt/mnebyvpn-web-relocated
test ! -e /etc/systemd/system/mnebyvpn-web-relocated.service
test ! -e /etc/systemd/system/mnebyvpn-web-relocated-tunnel.service
for p in 8792 8793 8794 55433 18449; do ! ss -H -lnt | awk "{print \$4}" | grep -Eq ":$p$"; done
test "$(df -Pm / | awk "END{print \$4}")" -gt 1000
install -d -m 0755 /opt/mnebyvpn-web-relocated /opt/mnebyvpn-web-relocated/rootfs
install -d -m 0700 /opt/mnebyvpn-web-relocated/private /opt/mnebyvpn-web-relocated/tls
ssh-keygen -q -t ed25519 -N "" -f /opt/mnebyvpn-web-relocated/private/tunnel_key
'
# Public key only, with server-side limited forwarding for web's existing dependencies.
key=$(de "cat '$base/private/tunnel_key.pub'")
[[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+\ .+$ ]]
printf '%s\n' "$key" | ru 'set -Eeuo pipefail; umask 077
test ! -e /var/lib/mnebyweb-relay
! getent passwd mnebyweb-relay >/dev/null
useradd --system --create-home --home-dir /var/lib/mnebyweb-relay --shell /usr/sbin/nologin mnebyweb-relay
install -d -m 0700 -o mnebyweb-relay -g "$(id -gn mnebyweb-relay)" /var/lib/mnebyweb-relay/.ssh
read -r k
[[ "$k" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+\ .+$ ]]
printf "restrict,port-forwarding,permitopen=\"127.0.0.1:55433\",permitopen=\"127.0.0.1:8793\",permitopen=\"127.0.0.1:8794\",command=\"/bin/false\" %s\n" "$k" >/var/lib/mnebyweb-relay/.ssh/authorized_keys
chown mnebyweb-relay:"$(id -gn mnebyweb-relay)" /var/lib/mnebyweb-relay/.ssh/authorized_keys
chmod 600 /var/lib/mnebyweb-relay/.ssh/authorized_keys
'
grep '^188\.120\.254\.223 ssh-ed25519 ' "$known" | de "cat > '$base/private/source_known_hosts'; chmod 600 '$base/private/source_known_hosts'"
# Try established private route first, otherwise use pinned encrypted public SSH.
route=$(de 'set -Eeuo pipefail
for host in 10.66.77.2 188.120.254.223; do
  if timeout 8 ssh -T -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o HostKeyAlias=188.120.254.223 -o UserKnownHostsFile=/opt/mnebyvpn-web-relocated/private/source_known_hosts -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o ClearAllForwardings=yes -i /opt/mnebyvpn-web-relocated/private/tunnel_key -N "mnebyweb-relay@$host" </dev/null >/dev/null 2>&1; then :
  else rc=$?; if [[ "$rc" == 124 ]]; then echo "$host"; exit 0; fi; fi
done
exit 2')
[[ "$route" == 10.66.77.2 || "$route" == 188.120.254.223 ]]
# Export immutable app filesystem (not the database). Environment and TLS travel over SSH pipes directly, never artifacts.
ru "bash -o pipefail -c 'docker export mnebyvpn-public-web | gzip -1'" | de "bash -o pipefail -c 'gzip -dc | tar --numeric-owner -xf - -C $base/rootfs'"
ru "docker inspect --format '{{json .Config.Env}}' mnebyvpn-public-web" | de "cat > '$base/private/env.json'; chmod 600 '$base/private/env.json'"
ru 'cat /etc/letsencrypt/live/mnebyvpn.site/fullchain.pem' | de "cat > '$base/tls/fullchain.pem'; chmod 600 '$base/tls/fullchain.pem'"
ru 'cat /etc/letsencrypt/live/mnebyvpn.site/privkey.pem' | de "cat > '$base/tls/privkey.pem'; chmod 600 '$base/tls/privkey.pem'"
ru 'cat /etc/nginx/sites-available/mnebyvpn-tls.conf' | de "cat > '$base/private/source-vhost.conf'; chmod 600 '$base/private/source-vhost.conf'"
# Stage config and units on the target, no changes to shared DNS/VPN listeners.
SSHPASS="$DE_PASSWORD" sshpass -e scp "${opts[@]}" "$root/scripts/owner-web-relocation-de-stage-20261230.py" "root@$target:$base/private/stage.py"
de "python3 '$base/private/stage.py' '$route' '$sha'"
# Public-IP check (with unchanged authoritative DNS).
for host in mnebyvpn.site www.mnebyvpn.site; do
  code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --connect-timeout 8 --max-time 15 --resolve "$host:443:$target" "https://$host/")
  if [[ "$host" == www.* ]]; then test "$code" = 301; else test "$code" = 200; fi
  echo "EXTERNAL_SNI_${host}=$code"
done
for path in /api/plans /api/auth/options /neo.css /robots.txt /sitemap.xml; do
  code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --connect-timeout 8 --max-time 15 --resolve "mnebyvpn.site:443:$target" "https://mnebyvpn.site$path")
  test "$code" = 200
  echo "EXTERNAL_PATH_$path=$code"
done
echo 'EXTERNAL_DE_WEB_STAGE=PASS'

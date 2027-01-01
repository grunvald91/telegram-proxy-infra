#!/usr/bin/env bash
# New dedicated, token-free Telegram API egress identity only. No old key access.
set -Eeuo pipefail
umask 077
[[ $(id -u) == 0 ]]
user=mneby-planeta-tg-relay
home=/var/lib/mneby-planeta-tg-relay
conf=/etc/ssh/sshd_config.d/90-mneby-planeta-tg-relay.conf
key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEQGDSYGu6+mA8iNpOncXfRVLCoejYxDLUYZ8uOufDzB planeta194-telegram-api-egress'
[[ $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print $2}') == SHA256:+SqoDNS4YTI9OKHifsEpbLwWof6oXONbdFX+GLSTlC0 ]]
[[ $(printf '%s\n' "$key" | ssh-keygen -lf /dev/stdin -E sha256 | awk '{print $2}') == SHA256:BQQhH6aCQ3km7UPBkWY0ez7VBdUmvFPrnJncTdbLEh0 ]]
# Prove this is the correct fresh identity; never modify an existing account.
! getent passwd "$user" >/dev/null
[[ ! -e "$home" && ! -L "$home" && ! -e "$conf" && ! -L "$conf" ]]
grep -Eq '^\s*Include\s+/etc/ssh/sshd_config[.]d/\*[.]conf([[:space:]]|$)' /etc/ssh/sshd_config
systemctl is-active --quiet ssh.service
/usr/sbin/sshd -t
code=$(curl -4 -sS --noproxy '*' --connect-timeout 8 --max-time 15 -o /dev/null -w '%{http_code}' https://api.telegram.org/)
case "$code" in 200|301|302|303|307|308|404) ;; *) exit 2;; esac
created=no
complete=no
rollback(){
  rc=$?
  trap - EXIT
  if [[ "$complete" != yes && "$created" == yes ]]; then
    rm -f -- "$conf" "$home/.ssh/authorized_keys"
    rmdir "$home/.ssh" "$home" 2>/dev/null || true
    userdel "$user" || true
    if /usr/sbin/sshd -t; then systemctl reload ssh.service || true; fi
    echo DE89_NEW_RELAY_ROLLED_BACK=true
  fi
  exit "$rc"
}
trap rollback EXIT
trap 'exit 143' TERM HUP INT
useradd --system --no-user-group --home-dir "$home" --no-create-home --shell /usr/sbin/nologin "$user"
created=yes
passwd -l "$user" >/dev/null
install -d -o root -g root -m 755 "$home" "$home/.ssh"
printf 'from="62.173.154.194",restrict,port-forwarding,permitopen="api.telegram.org:443",command="/bin/false" %s\n' "$key" > "$home/.ssh/authorized_keys"
chmod 644 "$home/.ssh/authorized_keys"
cat > "$conf" <<'CONF'
Match User mneby-planeta-tg-relay
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthorizedKeysFile .ssh/authorized_keys
    AllowTcpForwarding local
    PermitOpen api.telegram.org:443
    PermitListen none
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    GatewayPorts no
    PermitUserEnvironment no
    MaxSessions 0
    ForceCommand /bin/false
Match all
CONF
chmod 600 "$conf"
/usr/sbin/sshd -t
effective="$(/usr/sbin/sshd -T -C user=$user,host=planeta,addr=62.173.154.194)"
for exact in 'authenticationmethods publickey' 'pubkeyauthentication yes' 'passwordauthentication no' 'kbdinteractiveauthentication no' 'authorizedkeysfile .ssh/authorized_keys' 'allowtcpforwarding local' 'permitopen api.telegram.org:443' 'permitlisten none' 'allowstreamlocalforwarding no' 'allowagentforwarding no' 'x11forwarding no' 'permittty no' 'permittunnel no' 'gatewayports no' 'maxsessions 0' 'forcecommand /bin/false'; do
  grep -Fxq "$exact" <<< "$effective" || { echo "DE89_RELAY_EFFECTIVE_POLICY_MISMATCH"; exit 2; }
done
! grep -Fxq 'disableforwarding yes' <<< "$effective"
systemctl reload ssh.service
systemctl is-active --quiet ssh.service
complete=yes
echo DE89_NEW_DEDICATED_TELEGRAM_RELAY=STAGED
echo NO_OLD_KEY_OR_SERVICE_CHANGED=true

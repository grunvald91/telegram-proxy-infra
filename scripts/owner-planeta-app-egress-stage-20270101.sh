#!/usr/bin/env bash
# New, isolated app egress identities. Only public key material is committed.
set -Eeuo pipefail
umask 077
[[ $(id -u) == 0 ]]
[[ $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print $2}') == SHA256:+SqoDNS4YTI9OKHifsEpbLwWof6oXONbdFX+GLSTlC0 ]]
base=/var/lib/planeta-app-egress
conf=/etc/ssh/sshd_config.d/91-planeta-app-egress.conf
[[ ! -e "$base" && ! -L "$base" && ! -e "$conf" && ! -L "$conf" ]]
for u in planeta-servgo-relay planeta-eunoia-relay planeta-egress-enroll; do ! getent passwd "$u" >/dev/null; done
for p in 3181 3182; do ! ss -H -ltn "sport = :$p" | grep -q .; done
/usr/sbin/sshd -t
grep -Eq '^\s*Include\s+/etc/ssh/sshd_config[.]d/\*[.]conf([[:space:]]|$)' /etc/ssh/sshd_config
systemctl is-active --quiet ssh.service
install -d -m 755 "$base"
install -d -m 755 "$base"/enroll
for u in planeta-servgo-relay planeta-eunoia-relay; do
  useradd --system --no-user-group --home-dir "$base/$u" --no-create-home --shell /usr/sbin/nologin "$u"
  passwd -l "$u" >/dev/null
  install -d -o root -g root -m 755 "$base/$u" "$base/$u/.ssh"
done
useradd --system --user-group --home-dir "$base/planeta-egress-enroll" --no-create-home --shell /bin/sh planeta-egress-enroll
passwd -l planeta-egress-enroll >/dev/null
install -d -o root -g root -m 755 "$base/planeta-egress-enroll" "$base/planeta-egress-enroll/.ssh"
install -d -o planeta-egress-enroll -g planeta-egress-enroll -m 700 "$base/inbox"
cat > "$base/enroll/receive.py" <<'PY'
#!/usr/bin/python3
import os,re,sys
from pathlib import Path
base=Path('/var/lib/planeta-app-egress/inbox')
payload=sys.stdin.buffer.read(512)
try:
    lines=payload.decode('ascii').splitlines()
    if len(lines)!=2: raise ValueError()
    matches=[]
    for expected,line in zip(('servgo','eunoia'),lines):
        # Only Apache password hashes, no raw password, paths or instructions.
        if not re.fullmatch(expected+r':\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}',line): raise ValueError()
        matches.append(line)
    fd=os.open(base/'claimed',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    os.close(fd)
    for name,line in zip(('servgo','eunoia'),matches):
        fd=os.open(base/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as f: f.write(line+'\n')
    print('ENROLLMENT_RECEIVED')
except Exception:
    print('ENROLLMENT_REFUSED')
    sys.exit(1)
PY
chmod 755 "$base/enroll/receive.py"
printf 'from="62.173.154.194",restrict,port-forwarding,permitopen="127.0.0.1:3181",command="/bin/false" %s\n' 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIODH0pswQwei/1Jm3J5od8rIULZ4AxujZoz2A8B9mb9J' > "$base/planeta-servgo-relay/.ssh/authorized_keys"
printf 'from="62.173.154.194",restrict,port-forwarding,permitopen="127.0.0.1:3182",command="/bin/false" %s\n' 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA8YZxwuz4dZl/unubtpCDVPGF+0agmsIOoBrv1dX51P' > "$base/planeta-eunoia-relay/.ssh/authorized_keys"
printf 'from="62.173.154.194",restrict,command="/usr/bin/python3 /var/lib/planeta-app-egress/enroll/receive.py" %s\n' 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILpGviNPPz7sTjxcFFt+UPmiuICYliSF2gu0zbJ6uLI5' > "$base/planeta-egress-enroll/.ssh/authorized_keys"
chmod 644 "$base"/planeta-*/.ssh/authorized_keys
cat > "$conf" <<'CONF'
Match User planeta-servgo-relay,planeta-eunoia-relay,planeta-egress-enroll
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthorizedKeysFile .ssh/authorized_keys
    PermitListen none
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    GatewayPorts no
Match User planeta-servgo-relay
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:3181
    MaxSessions 0
    ForceCommand /bin/false
Match User planeta-eunoia-relay
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:3182
    MaxSessions 0
    ForceCommand /bin/false
Match User planeta-egress-enroll
    AllowTcpForwarding no
    PermitOpen none
    MaxSessions 1
    ForceCommand /usr/bin/python3 /var/lib/planeta-app-egress/enroll/receive.py
Match all
CONF
chmod 600 "$conf"
if ! /usr/sbin/sshd -t; then
  mv "$conf" "$base/invalid.conf"
  echo NEW_POLICY_INVALID
  exit 1
fi
for pair in planeta-servgo-relay:3181 planeta-eunoia-relay:3182; do
  u=${pair%:*}; p=${pair#*:}
  effective=$(/usr/sbin/sshd -T -C user="$u",host=planeta,addr=62.173.154.194)
  for exact in "permitopen 127.0.0.1:$p" "allowtcpforwarding local" "maxsessions 0" "passwordauthentication no" "authenticationmethods publickey" "forcecommand /bin/false"; do
    grep -Fxq "$exact" <<< "$effective" || { mv "$conf" "$base/invalid.conf"; exit 1; }
  done
done
e=$(/usr/sbin/sshd -T -C user=planeta-egress-enroll,host=planeta,addr=62.173.154.194)
grep -Fxq 'allowtcpforwarding no' <<< "$e"
grep -Fxq 'forcecommand /usr/bin/python3 /var/lib/planeta-app-egress/enroll/receive.py' <<< "$e"
systemctl reload ssh.service
echo DE89_NEW_APP_KEYS_STAGED
echo EXISTING_TELEGRAM_RELAY_UNCHANGED

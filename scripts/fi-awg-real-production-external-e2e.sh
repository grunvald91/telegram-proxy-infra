#!/usr/bin/env bash
# Real production FI217 AmneziaWG E2E: one ephemeral signed test client.
set -Eeuo pipefail
umask 077
test "$FI_USER" = root
test -n "$FI_PASSWORD"
test -n "$RU_PASSWORD"
ext="$RUNNER_TEMP/awgbin"
test -x "$ext/awg"
test -x "$ext/awg-quick"
test -x "$ext/amneziawg-go"
work="$RUNNER_TEMP/fi-awg-real-e2e"
mkdir -m 0700 "$work"
iface=awge2e0
ru_dir=''
fi_dir=''
grant_attempted=no
revoke_applied=no
client_up=no
echo_ip=''
stage=ru_host_identity
fail_stage(){
  local rc="$1"
  if (( rc != 0 )); then
    printf 'FI_AWG_E2E_FAILED_STAGE=%s rc=%s\n' "$stage" "$rc" >&2
  fi
}
# Masters are isolated to the protected per-run directory, never shared
# with another job, account or host. Explicitly close them after cleanup.
close_ssh(){
  if [[ -S "$work/ru-control" ]]; then
    timeout 5s ssh -F "$work/ru.cfg" -O exit ru-controller >/dev/null 2>&1 || true
  fi
  if [[ -S "$work/fi-control" ]]; then
    timeout 5s ssh -F "$work/fi.cfg" -O exit fi-node >/dev/null 2>&1 || true
  fi
}
trap 'rc=$?; fail_stage "$rc"; close_ssh; rm -rf -- "$work"; exit "$rc"' EXIT
# Retry only read-only SSH operations on transient sshpass/transport failures.
# Buffer stdout per attempt; a partial failed known-hosts read must never be
# concatenated with a successful one. No host-key or auth bypass.
retry_read(){
  local label="$1" attempt rc scratch="$work/.read-retry"
  shift
  for attempt in 1 2; do
    if "$@" > "$scratch"; then
      cat "$scratch"
      rm -f "$scratch"
      return 0
    else
      rc=$?
    fi
    rm -f "$scratch"
    if [[ "$rc" != 3 && "$rc" != 255 ]] || [[ "$attempt" == 2 ]]; then
      return "$rc"
    fi
    printf 'FI_AWG_E2E_READ_RETRY=%s rc=%s\n' "$label" "$rc" >&2
    sleep 3
  done
}
cat > "$work/ru.cfg" <<CFG
Host ru-controller
 HostName 188.120.254.223
 User root
 UserKnownHostsFile $GITHUB_WORKSPACE/ops/mnebydns-owner-ssh-known_hosts
 GlobalKnownHostsFile /dev/null
 HostKeyAlgorithms ssh-ed25519
 StrictHostKeyChecking yes
 UpdateHostKeys no
 PasswordAuthentication yes
 PubkeyAuthentication no
 KbdInteractiveAuthentication no
 BatchMode no
 ForwardAgent no
 ClearAllForwardings yes
 ControlMaster auto
 ControlPath $work/ru-control
 ControlPersist 120
 ProxyCommand none
 ConnectTimeout 12
 ServerAliveInterval 5
 ServerAliveCountMax 2
 LogLevel ERROR
CFG
ru(){ SSHPASS="$RU_PASSWORD" sshpass -e ssh -T -F "$work/ru.cfg" ru-controller "$@"; }
ru_put(){ SSHPASS="$RU_PASSWORD" sshpass -e scp -F "$work/ru.cfg" "$1" "ru-controller:$ru_dir/$2"; }
retry_read ru_host_identity ru 'test -f /root/mnebyvpn-controller/fi-known_hosts; test ! -L /root/mnebyvpn-controller/fi-known_hosts; test "$(stat -c "%u:%a" /root/mnebyvpn-controller/fi-known_hosts)" = "0:600"; cat /root/mnebyvpn-controller/fi-known_hosts' > "$work/fi-known"
stage=validate_fi_host_identity
python3 - "$work/fi-known" <<'PY'
import base64,pathlib,sys
data=pathlib.Path(sys.argv[1]).read_bytes()
assert data.endswith(b'\n') and data.count(b'\n')==1 and len(data)<512
host,kind,key=data.decode('ascii').strip().split()
assert (host,kind)==('fi.mnebyvpn.site','ssh-ed25519')
raw=base64.b64decode(key,validate=True)
assert len(raw)==51 and raw.startswith(b'\0\0\0\x0bssh-ed25519\0\0\0\x20')
PY
cat > "$work/fi.cfg" <<CFG
Host fi-node
 HostName 217.11.167.91
 User root
 UserKnownHostsFile $work/fi-known
 HostKeyAlias fi.mnebyvpn.site
 GlobalKnownHostsFile /dev/null
 HostKeyAlgorithms ssh-ed25519
 StrictHostKeyChecking yes
 UpdateHostKeys no
 PasswordAuthentication yes
 PubkeyAuthentication no
 KbdInteractiveAuthentication no
 BatchMode no
 ForwardAgent no
 ClearAllForwardings yes
 ControlMaster auto
 ControlPath $work/fi-control
 ControlPersist 120
 ProxyCommand none
 ConnectTimeout 12
 ServerAliveInterval 5
 ServerAliveCountMax 2
 LogLevel ERROR
CFG
fi_node(){ SSHPASS="$FI_PASSWORD" sshpass -e ssh -T -F "$work/fi.cfg" fi-node "$@"; }
fi_put(){ SSHPASS="$FI_PASSWORD" sshpass -e scp -F "$work/fi.cfg" "$1" "fi-node:$fi_dir/$2"; }
stage=fi_ssh_access
retry_read fi_ssh_access fi_node ':' >/dev/null
echo 'FI_AWG_E2E_CONTROL_SSH=PASS'
revoke(){
  # Do not disable errexit in normal execution; cleanup is already best effort.
  # An attempted grant may have applied before a lost SSH response.
  if [[ "$grant_attempted" != yes || "$revoke_applied" == yes || -z "$ru_dir" || -z "$fi_dir" ]];then return 0;fi
  python3 - "$work/request.json" "$work/revoke-request.json" <<'PY' || return $?
import json,sys
obj=json.load(open(sys.argv[1]));obj['op']='revoke'
with open(sys.argv[2],'w') as f:json.dump(obj,f)
PY
  ru_put "$work/revoke-request.json" revoke-request.json >/dev/null 2>&1 || return
  ru "timeout 15s python3 '$ru_dir/fi_awg_live_customer_e2e.py' --mode ru-sign --request '$ru_dir/revoke-request.json'" > "$work/revoke.json" 2>/dev/null || return
  fi_put "$work/revoke.json" revoke.json >/dev/null 2>&1 || return
  fi_node "timeout 35s python3 /opt/mnebyvpn-nodekit/awg_peer_grants.py --node-id fi-test-01 --mode apply --command '$fi_dir/revoke.json'" > "$work/revoke-applied.json" 2>/dev/null || return
  revoke_applied=yes
}
cleanup(){
  rc=$?
  trap - EXIT
  fail_stage "$rc"
  set +e
  sudo ip route del 10.73.91.1/32 dev "$iface" >/dev/null 2>&1
  if [[ -n "$echo_ip" ]];then sudo ip route del "$echo_ip/32" dev "$iface" >/dev/null 2>&1;fi
  if [[ "$client_up" == yes ]];then
    sudo env PATH="$ext:/usr/sbin:/usr/bin:/sbin:/bin" WG_QUICK_USERSPACE_IMPLEMENTATION="$ext/amneziawg-go" "$ext/awg-quick" down "$work/$iface.conf" >/dev/null 2>&1
  fi
  if [[ "$grant_attempted" == yes && "$revoke_applied" != yes ]]; then
    if ! revoke; then echo "FI_AWG_E2E_CLEANUP_REVOKE=not_confirmed" >&2; fi
  fi
  if [[ "$ru_dir" =~ ^/run/fi-awg-real-e2e\.[A-Za-z0-9]{8}$ ]];then ru "rm -rf -- '$ru_dir'" >/dev/null 2>&1;fi
  if [[ "$fi_dir" =~ ^/run/fi-awg-real-e2e\.[A-Za-z0-9]{8}$ ]];then fi_node "rm -rf -- '$fi_dir'" >/dev/null 2>&1;fi
  close_ssh
  rm -rf -- "$work"
  exit "$rc"
}
trap cleanup EXIT
stage=ru_temp_dir
ru_dir=$(ru 'umask 077; mktemp -d /run/fi-awg-real-e2e.XXXXXXXX')
stage=fi_temp_dir
fi_dir=$(fi_node 'umask 077; mktemp -d /run/fi-awg-real-e2e.XXXXXXXX')
[[ "$ru_dir" =~ ^/run/fi-awg-real-e2e\.[A-Za-z0-9]{8}$ ]] || exit 2
[[ "$fi_dir" =~ ^/run/fi-awg-real-e2e\.[A-Za-z0-9]{8}$ ]] || exit 2
for name in fi_awg_live_customer_e2e.py fi_awg_signed_canary.py fi_awg_production_policy.py awg_lifecycle.py install_components.py;do
  stage=ru_stage_script
  ru_put "nodekit/$name" "$name"
  stage=fi_stage_script
  fi_put "nodekit/$name" "$name"
done
stage=ru_stage_permissions
ru "chmod 0600 '$ru_dir/'*.py"
stage=fi_stage_permissions
fi_node "chmod 0600 '$fi_dir/'*.py"
stage=fi_services_and_slot
retry_read fi_services_and_slot fi_node 'for name in awg awg-watchdog awg-egress; do
  if systemctl is-active --quiet "mnebyvpn-nodekit-$name@fi-test-01.service"; then
    printf "FI_AWG_E2E_UNIT=%s:active\n" "$name" >&2
  else
    printf "FI_AWG_E2E_UNIT=%s:inactive_or_failed\n" "$name" >&2
    exit 42
  fi
done
ips=$(/opt/mnebyvpn-amneziawg/awg show awg0 allowed-ips) || exit 43
if printf "%s\n" "$ips" | grep -Fq "10.73.91.253/32"; then exit 44; fi'
stage=ru_release_state
retry_read ru_release_state ru 'value=$(docker exec mnebyvpn-stage-postgres psql -AtX -v ON_ERROR_STOP=1 -U mnebyvpn_stage -d mnebyvpn_stage -c "SELECT enabled::text FROM public.vpn_release_flags WHERE feature='\''vpn_awg_clients'\''"); test "$value" = true -o "$value" = false'
# Prevent a reserved synthetic address from ever colliding with a paying
# subscription. A live FI node alone cannot grant authorization here.
stage=ru_synthetic_slot
allocation_count=$(retry_read ru_synthetic_slot ru "docker exec mnebyvpn-stage-postgres psql -X -q -A -t -v ON_ERROR_STOP=1 -U mnebyvpn_stage -d mnebyvpn_stage -c \"SELECT count(*)::text FROM public.vpn_awg_peer_allocations WHERE node_id='fi-test-01' AND client_ipv4=inet '10.73.91.253';\"")
[[ "$allocation_count" == 0 ]] || { echo 'FI_AWG_LIVE_E2E_SYNTHETIC_SLOT=BLOCKED'; exit 2; }
echo 'FI_AWG_LIVE_E2E_SYNTHETIC_SLOT=NO_CUSTOMER_ALLOCATION'
# The previous external test left a fully signed-revoked entry. The FINITE
# local recovery helper is root-only, under the watchdog ledger lock, and
# verifies all currently active paying peers before touching only .253.
stage=fi_prune_stale
fi_node "timeout 30s python3 '$fi_dir/fi_awg_live_customer_e2e.py' --mode fi-prune-stale"
stage=fi_read_material
retry_read fi_material fi_node "timeout 30s python3 '$fi_dir/fi_awg_live_customer_e2e.py' --mode fi-material" > "$work/material.json"
stage=client_key_prepare
"$ext/awg" genkey > "$work/client.key"
"$ext/awg" pubkey < "$work/client.key" > "$work/client.pub"
python3 - "$work" <<'PY'
import json,uuid,sys,pathlib
root=pathlib.Path(sys.argv[1])
m=json.loads((root/'material.json').read_text())
assert m['nodeId']=='fi-test-01' and m['hostname']=='fi.mnebyvpn.site'
assert m['clientIp']=='10.73.91.253' and m['port']==51821
pub=(root/'client.pub').read_text().strip()
assert len(pub)==44 and pub.endswith('=')
req={'op':'grant','entitlementId':str(uuid.uuid4()),
     'peerPublicKey':pub,'clientIpv4':'10.73.91.253'}
(root/'request.json').write_text(json.dumps(req))
PY
stage=ru_request_copy
ru_put "$work/request.json" request.json
stage=ru_sign_grant
ru "timeout 15s python3 '$ru_dir/fi_awg_live_customer_e2e.py' --mode ru-sign --request '$ru_dir/request.json'" > "$work/grant.json"
stage=fi_grant_copy
fi_put "$work/grant.json" grant.json
stage=fi_grant_apply
grant_attempted=yes
fi_node "timeout 35s python3 /opt/mnebyvpn-nodekit/awg_peer_grants.py --node-id fi-test-01 --mode apply --command '$fi_dir/grant.json'" > "$work/grant-applied.json"
echo 'FI_AWG_LIVE_E2E_SIGNED_GRANT=PASS'
stage=public_endpoint_and_client_config
echo_ip=$(getent ahostsv4 api.ipify.org | awk '/STREAM/ {print $1;exit}')
[[ "$echo_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
# Resolve exactly the customer-visible endpoint; no direct-IP fallback.
python3 - <<'PY_DNS'
import socket
endpoint = 'fi.mnebyvpn.site'
addresses = {r[4][0] for r in socket.getaddrinfo(endpoint, 51821, type=socket.SOCK_DGRAM)}
if addresses != {'188.120.254.223'}:
    raise SystemExit('FI_AWG_PUBLIC_ENDPOINT_DNS_MISMATCH')
print('FI_AWG_PUBLIC_ENDPOINT_DNS=PASS')
PY_DNS
export FI_E2E_WORK="$work" FI_E2E_ECHO="$echo_ip"
python3 - <<'PY'
import json,pathlib,os
root=pathlib.Path(os.environ['FI_E2E_WORK'])
m=json.loads((root/'material.json').read_text())
key=(root/'client.key').read_text().strip()
lines=['[Interface]','Address = 10.73.91.253/32','PrivateKey = '+key,
'ListenPort = 0','MTU = 1280','Table = off','Jc = 0','Jmin = 0','Jmax = 0',
'S1 = 16','S2 = 16','S3 = 16','S4 = 16','H1 = 1','H2 = 2','H3 = 3','H4 = 4',
'HeaderProtectionKey = '+m['headerKey'],'RandomTrailers = on','DisableCookies = off','',
'[Peer]','PublicKey = '+m['serverPublicKey'],'Endpoint = '+m['hostname']+':'+str(m['port']),
'AllowedIPs = 10.73.91.1/32, '+os.environ['FI_E2E_ECHO']+'/32',
'PersistentKeepalive = 10','']
file=root/'awge2e0.conf';file.write_text('\n'.join(lines));file.chmod(0o600)
PY
stage=client_interface_up
sudo env PATH="$ext:/usr/sbin:/usr/bin:/sbin:/bin" WG_QUICK_USERSPACE_IMPLEMENTATION="$ext/amneziawg-go" "$ext/awg-quick" up "$work/$iface.conf" >/dev/null
client_up=yes
# Confirm the AWG client actually resolved the advertised ingress.
[[ "$(sudo "$ext/awg" show "$iface" endpoints | awk 'NF==2 {print $2;exit}')" == 188.120.254.223:51821 ]]
echo 'FI_AWG_PUBLIC_ENDPOINT_SELECTED=PASS'
sudo ip route add 10.73.91.1/32 dev "$iface"
sudo ip route add "$echo_ip/32" dev "$iface"
stage=client_handshake
sudo ping -I "$iface" -n -c 3 -W 4 10.73.91.1 >/dev/null
handshake=$(sudo "$ext/awg" show "$iface" latest-handshakes | awk 'NF==2 {print $2;exit}')
[[ "$handshake" =~ ^[1-9][0-9]*$ ]] || exit 2
stage=client_https_egress
curl --noproxy '*' --interface "$iface" -4 --fail --silent --show-error --connect-timeout 8 --max-time 16 -o "$work/observed-ip" --resolve "api.ipify.org:443:$echo_ip" https://api.ipify.org
[[ "$(cat "$work/observed-ip")" == 217.11.167.91 ]] || exit 2
transfer=$(sudo "$ext/awg" show "$iface" transfer | awk 'NF==3 && $2~/^[0-9]+$/ && $3~/^[0-9]+$/ && $2>0 && $3>0 {print "yes"}')
[[ "$transfer" == yes ]] || exit 2
echo 'FI_AWG_LIVE_E2E_HANDSHAKE=PASS'
echo 'FI_AWG_LIVE_E2E_HTTPS_EGRESS=PASS'
echo 'FI_AWG_LIVE_E2E_ENCRYPTED_BYTES=PASS'
stage=fi_signed_revoke
revoke
[[ "$revoke_applied" == yes ]] || exit 2
retry_read fi_revoke_slot fi_node 'ips=$(/opt/mnebyvpn-amneziawg/awg show awg0 allowed-ips) && ! printf "%s\n" "$ips" | grep -Fq "10.73.91.253/32"'
echo 'FI_AWG_LIVE_E2E_REVOKE=PASS'
stage=proof_prepare
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
read=lambda f:json.loads((p/f).read_text())
record={'magic':'FI_AWG_LIVE_E2E_V1',
'grant':read('grant.json'),'grantApplied':read('grant-applied.json'),
'revoke':read('revoke.json'),'revokeApplied':read('revoke-applied.json'),
'external':{'handshake':True,'encryptedBytes':True,'ping':True,
'https':True,'egressIp':'217.11.167.91'},
'serverPublicKey':read('material.json')['serverPublicKey']}
(p/'proof.json').write_text(json.dumps(record,separators=(',',':')))
(p/'proof.json').chmod(0o600)
PY
stage=ru_proof_copy
ru_put "$work/proof.json" proof.json
stage=ru_record_proof
ru "timeout 40s python3 '$ru_dir/fi_awg_live_customer_e2e.py' --mode ru-record --request '$ru_dir/proof.json'"
echo 'FI_AWG_LIVE_E2E_POOL_FRESH=PASS'
# The exact signed revoke cannot be replayed after 45 seconds.
# Remove ONLY the synthetic disabled ledger tombstone, preserving customer peers.
stage=fi_preserve_customer_peers
sleep 50
fi_node "timeout 30s python3 '$fi_dir/fi_awg_live_customer_e2e.py' --mode fi-prune --request '$fi_dir/revoke.json'"
echo 'FI_AWG_LIVE_E2E_CUSTOMER_PEERS_PRESERVED=PASS'

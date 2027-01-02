#!/usr/bin/env bash
# Real production FI217 AmneziaWG E2E: one ephemeral signed test client.
set -Eeuo pipefail
umask 077
# Gate deletion triggers path-based workflow; do not contact either remote.
if [[ ! -f nodekit/ru62-direct-gate.json ]]; then echo 'RU62_DIRECT_GATE_ABSENT_NO_REMOTE_ACTION'; exit 0; fi
test "$FI_USER" = root
test -n "$FI_PASSWORD"
test -n "$RU_PASSWORD"
work="$RUNNER_TEMP/ru62-direct-fi-awg"
mkdir -m 0700 "$work"
iface=awge2e0
ru_dir=''
fi_dir=''
grant_attempted=no
revoke_applied=no
client_up=no
leave_grant=no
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
assert data==b'fi.mnebyvpn.site ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHhuXe5FlfPF99dIQgFGZ6FmvnguLbmdLSpAdTsCW/Yr\n', 'FI pinned host identity mismatch'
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
  if [[ "$grant_attempted" == yes && "$revoke_applied" != yes && "$leave_grant" != yes ]]; then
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

stage=validate_direct_gate
python3 - "$work" "$MODE" <<'PY'
import datetime as dt,json,pathlib,re,sys,uuid
p=pathlib.Path("nodekit/ru62-direct-gate.json");g=json.loads(p.read_text())
assert set(g)=={"schema_version","source","endpoint","approved_at","operator_approved","entitlementId","peerPublicKey","recipientPublicPem","synthetic_only","observe_packets"}
assert g["schema_version"]==1 and g["source"]=="62.173.154.194" and g["endpoint"]=="217.11.167.91:51821" and g["operator_approved"] is True and g["synthetic_only"] is True and g["observe_packets"] is True
assert str(uuid.UUID(g["entitlementId"]))==g["entitlementId"] and re.fullmatch(r"[A-Za-z0-9+/]{43}=",g["peerPublicKey"])
age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g["approved_at"].replace("Z","+00:00"))).total_seconds()
assert sys.argv[2] in ('grant','cleanup')
# Cleanup may run later than grant but never authorize a new grant.
assert -30<=age<=(900 if sys.argv[2]=='grant' else 3600)
w=pathlib.Path(sys.argv[1]);(w/"request.json").write_text(json.dumps({"op":"grant","entitlementId":g["entitlementId"],"peerPublicKey":g["peerPublicKey"],"clientIpv4":"10.73.91.253"}))
pem=g["recipientPublicPem"];assert isinstance(pem,str) and len(pem)<2000 and pem.startswith("-----BEGIN PUBLIC KEY-----")
(w/"recipient.pem").write_text(pem)
PY
observe_id=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["entitlementId"])' "$work/request.json")
[[ "$observe_id" =~ ^[0-9a-f-]{36}$ ]]
observe_dir="/run/ru62-fi-observe-$observe_id"
observe_unit="mneby-ru62-fi-observe-$observe_id"
if [[ "$MODE" == cleanup ]]; then
  # Independent cleanup after grant job; no dependency on local client success.
  stage=cleanup_wait
  sleep 90
  stage=cleanup_exact_slot
  fi_node '/opt/mnebyvpn-amneziawg/awg show awg0 allowed-ips' > "$work/current-ips"
  python3 - "$work" <<'PY'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1]);pub=json.loads((w/"request.json").read_text())["peerPublicKey"]
for row in (w/"current-ips").read_text().splitlines():
 if "10.73.91.253/32" in row:assert row.split()[0]==pub,"reserved slot owned by other peer"
PY
  grant_attempted=yes
  stage=cleanup_signed_revoke
  if revoke; then echo 'RU62_DIRECT_SIGNED_REVOKE_APPLIED=true'; else echo 'RU62_DIRECT_SIGNED_REVOKE_APPLIED=false' >&2; fi
  stage=cleanup_absence
  retry_read fi_revoke_slot fi_node 'ips=$(/opt/mnebyvpn-amneziawg/awg show awg0 allowed-ips) && ! printf "%s\n" "$ips" | grep -Fq "10.73.91.253/32"'
  echo 'RU62_DIRECT_SLOT_ABSENCE_VERIFIED=true'
  if [[ "$revoke_applied" == yes ]]; then
    sleep 50
    fi_node "timeout 30s python3 '$fi_dir/fi_awg_live_customer_e2e.py' --mode fi-prune --request '$fi_dir/revoke.json'"
  fi
  stage=observer_summary
  # Revoke and slot-absence are independently verified above before reading counts.
  if fi_node "test -f '$observe_dir/summary.json' && test ! -L '$observe_dir/summary.json' && test \"\$(stat -c '%u:%a' '$observe_dir/summary.json')\" = '0:600' && cat '$observe_dir/summary.json'" > "$work/observer-summary.json"; then
    python3 - "$work/observer-summary.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));assert set(x)=={"ready","complete","duration_seconds","dropped","inbound","outbound","unparsed"}
assert all(type(x[k]) is int and 0<=x[k]<=1000000 for k in ("duration_seconds","inbound","outbound","unparsed"))
assert type(x["ready"]) is bool and type(x["complete"]) is bool
assert x["dropped"] is None or type(x["dropped"]) is int
print("RU62_DIRECT_FI_HEADER_COUNTS="+json.dumps(x,separators=(",",":")))
PY
    fi_node "test ! -L '$observe_dir' && test \"\$(stat -c '%u:%a' '$observe_dir')\" = '0:700' && rm -f -- '$observe_dir/observer.py' '$observe_dir/ready.json' '$observe_dir/summary.json' && rmdir -- '$observe_dir'" >/dev/null
  else
    echo 'RU62_DIRECT_FI_HEADER_COUNTS=unavailable'
  fi
  leave_grant=yes
  exit 0
fi
[[ "$MODE" == grant ]]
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

stage=fi_prepare_observer
fi_put "nodekit/ru62_fi_header_observe.py" observer.py
fi_node "set -e; umask 077; mkdir -m 0700 '$observe_dir'; install -m 0600 '$fi_dir/observer.py' '$observe_dir/observer.py'; systemd-run --quiet --collect --unit='$observe_unit' --property=RuntimeMaxSec=130s /usr/bin/python3 -B '$observe_dir/observer.py' --state '$observe_dir'; for n in 1 2 3 4 5 6 7 8 9 10; do if test -f '$observe_dir/ready.json'; then exit 0; fi; sleep 1; done; exit 51"
echo 'RU62_DIRECT_FI_HEADER_OBSERVER_READY=true'
stage=ru_sign_grant
ru_put "$work/request.json" request.json
ru "timeout 15s python3 '$ru_dir/fi_awg_live_customer_e2e.py' --mode ru-sign --request '$ru_dir/request.json'" > "$work/grant.json"
stage=fi_grant_apply
fi_put "$work/grant.json" grant.json
grant_attempted=yes
fi_node "timeout 35s python3 /opt/mnebyvpn-nodekit/awg_peer_grants.py --node-id fi-test-01 --mode apply --command '$fi_dir/grant.json'" > "$work/grant-applied.json"
# Encrypt FI header material to target's ephemeral RSA public key before any output.
stage=encrypt_material
python3 -B nodekit/ru62_material_seal.py encrypt --public-key "$work/recipient.pem" --output "$work/material.mnebak" < "$work/material.json"
printf 'RU62_DIRECT_MATERIAL_MNEBAK_BASE64=%s\n' "$(base64 -w0 "$work/material.mnebak")"
echo 'RU62_DIRECT_SIGNED_GRANT_APPLIED=true;LEASE_SECONDS=180;NO_POOL_UPDATE=true'
leave_grant=yes

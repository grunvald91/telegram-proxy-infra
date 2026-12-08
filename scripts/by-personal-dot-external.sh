#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
source_file="$1"
label="$2"
[[ "$label" =~ ^[a-z0-9]{12}$ ]]
[[ "$source_file" =~ ^/tmp/by-dot-canary\.[a-zA-Z0-9]{8}/source\.tgz$ ]]
test -f "$source_file"
test ! -L "$source_file"
cert_dir=/var/lib/mnebydns/by-country-issued-v1
test -f "$cert_dir/fullchain.pem" && test -f "$cert_dir/privkey.pem"
test "$(uname -m)" = x86_64
command -v runuser >/dev/null
command -v timeout >/dev/null
tmp="$(mktemp -d /tmp/by-personal-dot-e2e.XXXXXXXX)"
cleanup(){
    if [[ -f "$tmp/armed" ]]; then
        if ! bash "$tmp/route.sh" restore; then
            echo BY_CLEANUP_LEFT_TO_WATCHDOG; return 3
        fi
    fi
    systemctl stop "mnebydns-by-restore-${tmp##*.}.timer" >/dev/null 2>&1 || true
    rm -rf -- "$tmp"
}
trap cleanup EXIT
test -f "$source_file.route"
test ! -L "$source_file.route"
install -m 700 "$source_file.route" "$tmp/route.sh"
chmod 755 "$tmp"
install -d -m 755 "$tmp/grants" "$tmp/source"
tar --extract --gzip --directory "$tmp/source" --no-same-owner --no-same-permissions -f "$source_file"
chmod -R a+rX "$tmp/source"
test -x "$tmp/source/.by-node22"
"$tmp/source/.by-node22" --version | grep -Fxq v22.16.0
install -m 644 "$cert_dir/fullchain.pem" "$tmp/cert.pem"
install -m 640 -g "$(id -gn nobody)" "$cert_dir/privkey.pem" "$tmp/key.pem"
python3 - "$tmp" "$(id -g nobody)" "$label" <<'PY'
import hashlib, ipaddress, json, os, pathlib, secrets, signal, socket, ssl, struct, subprocess, sys, time
directory, pilot_gid = pathlib.Path(sys.argv[1]), int(sys.argv[2])
ingress = '89.125.90.101'
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port = sock.getsockname()[1]
raw = json.dumps(['www.youtube.com','youtubei.googleapis.com','*.googlevideo.com']).encode()
(directory/'policy.json').write_bytes(raw)
(directory/'policy.json').chmod(0o644)
label = sys.argv[3]
host = label+'.by.mnebyvpn.site'
unknown = ('a' if label[0]!='a' else 'b')+label[1:]+'.by.mnebyvpn.site'
digest = hashlib.sha256(b'MNEBYVPN_BY_PERSONAL_DOT_V1\0'+label.encode()).hexdigest()
def grants(rows):
    candidate = directory/'grants'/'temp'
    candidate.write_text(json.dumps(rows))
    os.chown(candidate,0,pilot_gid)
    candidate.chmod(0o640)
    candidate.replace(directory/'grants'/'grants.json')
now = time.time_ns()//1_000_000
grants([{'digest':digest,'issuedAt':now,'expiresAt':now+120_000}])
env = {
    'MNEBYVPN_ENV':'production','MNEBYDNS_BY_PILOT_ENABLED':'yes',
    'MNEBYDNS_BY_PRIVATE_PORT':str(port),'MNEBYDNS_BY_TLS_CERT_FILE':str(directory/'cert.pem'),
    'MNEBYDNS_BY_TLS_KEY_FILE':str(directory/'key.pem'),'MNEBYDNS_BY_VERIFIED_INGRESS_IPV4':ingress,
    'MNEBYDNS_BY_ORIGIN_DOT_IPV4':'9.9.9.9','MNEBYDNS_BY_ORIGIN_DOT_TLS_NAME':'dns.quad9.net',
    'MNEBYDNS_BY_ROUTE_POLICY_FILE':str(directory/'policy.json'),'MNEBYDNS_BY_ROUTE_POLICY_SHA256':hashlib.sha256(raw).hexdigest(),
    'MNEBYDNS_BY_GRANT_FILE':str(directory/'grants'/'grants.json'),
}
args=['timeout','--signal=TERM','--kill-after=3s','100s','runuser','-u','nobody','--',str(directory/'source'/'.by-node22'),
      '--experimental-strip-types','--input-type=module','-e',
      'import {createConfiguredBelarusPilot} from "./apps/service/src/belarus-personal-dot-pilot.ts";'
      'const {server,port,host}=createConfiguredBelarusPilot();server.listen(port,host);setTimeout(()=>process.exit(0),90000)']
def exact(conn,n):
    data=b''
    while len(data)<n:
        new=conn.recv(n-len(data))
        if not new: raise RuntimeError('truncated DNS reply')
        data+=new
    return data
def dns(conn,domain,qtype,ident):
    q=struct.pack('!HHHHHH',ident,256,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in domain.split('.'))+struct.pack('!BHH',0,qtype,1)
    conn.sendall(struct.pack('!H',len(q))+q)
    a=exact(conn,struct.unpack('!H',exact(conn,2))[0])
    response_id,flags, questions,answers,_,_=struct.unpack_from('!HHHHHH',a)
    if response_id!=ident or questions!=1 or not flags&0x8000:raise RuntimeError('bad DNS framing')
    return flags&15,answers,a
def tls(sni):
    raw=socket.create_connection(('127.0.0.1',port),timeout=7)
    try:return ssl.create_default_context().wrap_socket(raw,server_hostname=sni)
    except Exception:raw.close();raise
stage='native_runtime'
proc=None
try:
    proc=subprocess.Popen(args,cwd=directory/'source',env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin',**env},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
    stage='strict_tls'
    ready=False
    for _ in range(25):
        if proc.poll() is not None:raise RuntimeError('pilot process exited')
        try:
            with tls(host):ready=True
            break
        except (OSError,ValueError):time.sleep(.4)
    if not ready:raise RuntimeError('owner pilot did not reach strict TLS readiness')
    content='rr1---sn-gxuo03g-ig3s.googlevideo.com'
    with tls(host) as conn:
        stage='mapped_a'
        for domain in (content,'www.youtube.com','youtubei.googleapis.com'):
            r,n,p=dns(conn,domain,1,1)
            assert (r,n,p[-4:])==(0,1,ipaddress.ip_address(ingress).packed)
        stage='no_bypass_records'
        for kind in (28,64,65):
            assert dns(conn,content,kind,kind)[:2]==(0,0)
        stage='ordinary_dns'
        r,n,_=dns(conn,'example.com',1,5)
        assert r==0 and n>=1
        stage='unknown_denial'
        with tls(unknown) as denied:
            assert dns(denied,content,1,6)[:2]==(2,0)
        stage='revoke_live_connection'
        grants([])
        assert dns(conn,content,1,7)[:2]==(2,0)
    print('BY_PILOT_CA_TLS=true')
    print('BY_PILOT_MAPPED_DNS_A_ON_DIRECT=true')
    print('BY_PILOT_ORDINARY_AND_REVOCATION=true')
    # Reauthorize the synthetic name only for the short external probe.
    now = time.time_ns()//1_000_000
    grants([{'digest':digest,'issuedAt':now,'expiresAt':now+60_000}])
    stage='public_sni_apply'
    subprocess.run(['/bin/bash',str(directory/'route.sh'),'apply',str(port)],check=True,timeout=25)
    print('BY_PUBLIC_WINDOW_READY=true',flush=True)
    time.sleep(27)
    grants([])
    stage='public_sni_restore'
    subprocess.run(['/bin/bash',str(directory/'route.sh'),'restore'],check=True,timeout=20)
except Exception as exc:
    print('BY_PILOT_FAILED_STAGE='+stage+' TYPE='+type(exc).__name__)
    sys.exit(3)
finally:
    if proc is not None and proc.poll() is None:
        try:os.killpg(proc.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        try:proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            try:os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            proc.wait(timeout=4)
PY

#!/usr/bin/env python3
"""Transactionally load the active DE personal DNS policy into the BY listener."""
from contextlib import contextmanager
import fcntl
import grp
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
import secrets
import socket
import ssl
import stat
import struct
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location('by_source',Path(__file__).with_name('by-policy-source.py'))
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)
ROOT=Path('/var/lib/mnebydns/by-de89-owner-v1')
UNIT='mnebydns-by-dot.service'
DROP=Path('/etc/systemd/system')/(UNIT+'.d')/'70-shared-de-policy.conf'
ADDR=ipaddress.IPv4Address('89.125.90.101')
CTX=ssl.create_default_context()


def run(*args):
    subprocess.run(args,check=True,timeout=25,capture_output=True)


def atomic(path,data,mode=0o644,gid=0):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            os.fchown(f.fileno(),0,gid)
            os.fchmod(f.fileno(),mode)
            f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)


def recv(sock,count):
    data=b''
    while len(data)<count:
        chunk=sock.recv(count-len(data))
        if not chunk:
            raise OSError('incomplete_dns_response')
        data+=chunk
    return data


def query(sock,name,rr):
    ident=secrets.randbelow(65536)
    qname=b''.join(bytes([len(part)])+part.encode('ascii') for part in name.split('.'))+b'\0'
    question=qname+struct.pack('!HH',rr,1)
    body=struct.pack('!HHHHHH',ident,256,1,0,0,0)+question
    sock.sendall(struct.pack('!H',len(body))+body)
    ans=recv(sock,struct.unpack('!H',recv(sock,2))[0])
    rid,flags,qd,an,_,_=struct.unpack_from('!HHHHHH',ans)
    if rid!=ident or not flags&0x8000 or qd!=1 or ans[12:12+len(question)]!=question:
        raise ValueError('invalid_dns_response')
    return flags&15,an,ans[12+len(question):]


def tls(address,port,sni):
    with socket.create_connection((address,port),timeout=4) as sock:
        return CTX.wrap_socket(sock,server_hostname=sni)


def check_mapped(sock,name):
    code,count,response=query(sock,name,1)
    if (code,count)!=(0,1) or len(response)!=16 or response[:6]!=b'\xc0\x0c\x00\x01\x00\x01' or response[-6:]!=b'\x00\x04'+ADDR.packed:
        raise ValueError('mapped_dns_mismatch')


def probe_names(rules):
    result=[]
    for rule in sorted(set(rules)):
        if rule.startswith('*.'):
            suffix=rule[2:]
            name=('qa.'+suffix) if len(suffix)<=250 else ('q.'+suffix)
        else:
            name=rule
        if len(name)<=253:
            result.append(name)
        else:
            raise ValueError('unsampleable_wildcard')
    return result


def probe(label,rules,endpoint='127.0.0.1',port=18857):
    sni=label+'.by.mnebyvpn.site'
    names=probe_names(rules)
    with tls(endpoint,port,sni) as sock:
        for index,name in enumerate(names):
            try:
                check_mapped(sock,name)
                # The production BY listener allows 30 requests/s and a burst of 60
                # per credential across all connections; test below that ceiling.
                if len(names)>50:
                    time.sleep(.04)
            except Exception:
                print(f'BY_POLICY_PROBE_FAILED_RULE_INDEX={index}',flush=True)
                raise
        if [query(sock,'www.youtube.com',rr)[:2] for rr in (28,64,65)]!=[(0,0)]*3:
            raise ValueError('unexpected_alternative_dns_records')
        code,count,answer=query(sock,'example.com',1)
        if code!=0 or count<1 or ADDR.packed in answer:
            raise ValueError('ordinary_dns_misrouted')


def verify_legacy():
    with tls(str(ADDR),853,'dns.mnebyvpn.site') as sock:
        fingerprint=hashlib.sha256(sock.getpeercert(binary_form=True)).digest()
        code,count,_=query(sock,'example.com',1)
        if code!=0 or count<1:
            raise ValueError('legacy_dns_failed')
        return fingerprint


def candidate_env(digest):
    if not re.fullmatch(r'[0-9a-f]{64}',digest):
        raise ValueError('bad_policy_digest')
    candidate=ROOT/('policy-shared-'+digest+'.json')
    return ('[Service]\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_FILE='+str(candidate)+
            '\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_SHA256='+digest+'\n').encode()


@contextmanager
def decision_lock(work):
    with os.fdopen(os.open(work/'decision.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600),'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        yield


def restore_grant_if_unchanged(work, gid):
    staged_path=work/'synthetic.json'
    if not staged_path.exists():
        return
    original=(work/'original-grants.json').read_bytes()
    staged=staged_path.read_bytes()
    grant=ROOT/'grants.json'
    live=grant.read_bytes()
    if live==staged:
        atomic(grant,original,0o640,gid)
    elif live!=original:
        # Another owner update must never be replaced with a stale snapshot.
        raise ValueError('BY_GRANT_RESTORE_REFUSED_DRIFT')


def rollback(work):
    with decision_lock(work):
        if (work/'accepted').exists() or (work/'restored').exists():
            return
        record=json.loads((work/'transaction.json').read_bytes())
        expected=candidate_env(record['digest'])
        previous=bytes.fromhex(record['previous']) if record['previous'] is not None else None
        current=DROP.read_bytes() if DROP.exists() else None
        pending=work/'recovery-pending'
        if current==expected and current!=previous:
            atomic(pending,b'yes\n',0o600)
            if previous is None:
                DROP.unlink(missing_ok=True)
            else:
                atomic(DROP,previous)
        elif current!=previous:
            raise ValueError('BY_POLICY_ROLLBACK_REFUSED_DRIFT')
        if pending.exists():
            # If daemon-reload or restart failed once, try again even though the
            # old bytes have already been restored on disk.
            run('systemctl','daemon-reload')
            run('systemctl','restart',UNIT)
            run('systemctl','is-active','--quiet',UNIT)
        restore_grant_if_unchanged(work,grp.getgrnam('mnebydns-by-dot').gr_gid)
        atomic(work/'restored',b'yes\n',0o600)


def accept_transaction(work, digest, gid):
    with decision_lock(work):
        if (work/'restored').exists() or (work/'recovery-pending').exists():
            raise ValueError('BY_POLICY_ALREADY_ROLLED_BACK')
        if not DROP.exists() or DROP.read_bytes()!=candidate_env(digest):
            raise ValueError('BY_POLICY_COMMIT_REFUSED_DRIFT')
        restore_grant_if_unchanged(work,gid)
        atomic(work/'accepted',b'yes\n',0o600)


def apply_transaction(work, snapshot, expected_digest, label):
    if ROOT.is_symlink() or not (ROOT/'committed').is_file():
        raise ValueError('unexpected_by_runtime')
    run('systemctl','is-active','--quiet',UNIT)
    if DROP.parent.is_symlink() or DROP.is_symlink():
        raise ValueError('unsafe_dropin_path')
    grant=ROOT/'grants.json'
    gid=grp.getgrnam('mnebydns-by-dot').gr_gid
    with os.fdopen(os.open(ROOT/'owner-issuance.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600),'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        meta=grant.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=0 or meta.st_gid!=gid or stat.S_IMODE(meta.st_mode)!=0o640 or meta.st_size>2048:
            raise ValueError('invalid_by_grant_file')
        history=grant.read_bytes()
        rows=json.loads(history)
        if not isinstance(rows,list) or len(rows)>1:
            raise ValueError('no_free_probe_slot')
        raw,digest,count=source.decode_snapshot(snapshot,expected_digest)
        if count<500:
            raise ValueError('shared_policy_not_complete')
        rules=json.loads(raw)
        now=time.time_ns()//1_000_000
        probe_digest=hashlib.sha256(b'MNEBYVPN_BY_PERSONAL_DOT_V1\0'+label.encode()).hexdigest()
        candidate=ROOT/('policy-shared-'+digest+'.json')
        previous=DROP.read_bytes() if DROP.exists() else None
        DROP.parent.mkdir(mode=0o755,exist_ok=True)
        atomic(work/'transaction.json',json.dumps({'digest':digest,'previous':previous.hex() if previous is not None else None}).encode(),0o600)
        # This systemd timer survives SSH/CI cancellation and cannot modify
        # shared listeners. The synthetic grant expires independently.
        timer='mnebydns-by-policy-rollback-'+work.name.split('.')[-1]
        run('systemd-run','--unit='+timer,'--on-active=160s','/usr/bin/python3','-B',str(Path(__file__).resolve()),'rollback',str(work))
        try:
            print('BY_POLICY_PHASE=write_candidate',flush=True)
            with decision_lock(work):
                if (work/'restored').exists() or (work/'recovery-pending').exists():
                    raise ValueError('BY_POLICY_ALREADY_ROLLED_BACK')
                atomic(candidate,raw)
                staged=(json.dumps(rows+[{'digest':probe_digest,'issuedAt':now,'expiresAt':now+150000}])+'\n').encode()
                atomic(work/'original-grants.json',history,0o600)
                atomic(work/'synthetic.json',staged,0o600)
                atomic(grant,staged,0o640,gid)
                desired=candidate_env(digest)
                if desired!=previous:
                    atomic(DROP,desired)
                    run('systemctl','daemon-reload')
                    run('systemctl','restart',UNIT)
            print('BY_POLICY_PHASE=wait_for_listener',flush=True)
            run('systemctl','is-active','--quiet',UNIT)
            for _ in range(30):
                try:
                    with tls('127.0.0.1',18857,label+'.by.mnebyvpn.site'):
                        break
                except OSError:
                    time.sleep(.5)
            else:
                raise TimeoutError('BY_PRIVATE_LISTENER_NOT_READY')
            print('BY_POLICY_PHASE=verify_full_policy',flush=True)
            probe(label,rules)
            print(f'BY_FULL_SHARED_POLICY_LOCAL_DNS_VERIFIED={count}',flush=True)
            end=time.monotonic()+70
            while not (work/'commit-request').is_file():
                if time.monotonic()>end:
                    raise TimeoutError('BY_EXTERNAL_GATE_TIMEOUT')
                time.sleep(.25)
            run('systemctl','is-active','--quiet',UNIT)
            accept_transaction(work,digest,gid)
        except BaseException:
            rollback(work)
            raise
        run('systemctl','stop',timer+'.timer')
        print('BY_FULL_SHARED_POLICY_COMMITTED=true',flush=True)


PAID_ROOT=Path('/var/lib/mnebydns/by-de89-customers-v1')
PAID_UNIT='mnebydns-by-de-customer.service'
PAID_DROP=Path('/etc/systemd/system')/(PAID_UNIT+'.d')/'70-shared-de-policy.conf'


def paid_env(digest):
    if not re.fullmatch(r'[0-9a-f]{64}',digest):
        raise ValueError('bad_paid_policy_digest')
    return ('[Service]\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_FILE='+str(PAID_ROOT/('policy-shared-'+digest+'.json'))+
            '\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_SHA256='+digest+'\n').encode()


def current_policy(unit,root):
    run('systemctl','is-active','--quiet',unit)
    pid=subprocess.check_output(['systemctl','show','-p','MainPID','--value',unit],text=True,timeout=6).strip()
    if not pid.isdigit() or int(pid)<=0:
        raise ValueError('by_listener_unavailable')
    env=dict(row.split('=',1) for row in Path('/proc/'+pid+'/environ').read_bytes().decode().split('\0') if '=' in row)
    path=Path(env['MNEBYDNS_BY_ROUTE_POLICY_FILE'])
    if path.parent!=root or path.is_symlink() or not path.is_file():
        raise ValueError('unexpected_by_policy_path')
    meta=path.stat()
    if meta.st_uid!=0 or meta.st_mode&0o022 or not 1<=meta.st_size<=500000:
        raise ValueError('unsafe_by_policy_file')
    raw=path.read_bytes()
    digest=hashlib.sha256(raw).hexdigest()
    if digest!=env['MNEBYDNS_BY_ROUTE_POLICY_SHA256']:
        raise ValueError('by_policy_digest_mismatch')
    return raw,digest


def paid_current():
    raw,digest=current_policy(PAID_UNIT,PAID_ROOT)
    digest,count=source.validate(raw,digest)
    if count<500:raise ValueError('incomplete_paid_policy')
    return raw,digest


def paid_denial():
    # A disposable unknown hostname checks the paid listener's public and
    # local transport and fail-closed admission, without creating any grants.
    sni='by-'+secrets.token_hex(6)+'.by.mnebyvpn.site'
    for endpoint,port in (('127.0.0.1',18859),(str(ADDR),853)):
        with tls(endpoint,port,sni) as sock:
            if query(sock,'example.com',1)[:2]!=(2,0):
                raise ValueError('paid_unknown_credential_not_denied')


def paid_rollback(work):
    with decision_lock(work):
        if (work/'paid-accepted').exists() or (work/'paid-restored').exists():
            return
        record=json.loads((work/'paid-transaction.json').read_bytes())
        expected=paid_env(record['digest'])
        previous=bytes.fromhex(record['previous']) if record['previous'] is not None else None
        current=PAID_DROP.read_bytes() if PAID_DROP.exists() else None
        pending=work/'paid-recovery-pending'
        if current==expected and current!=previous:
            atomic(pending,b'yes\n',0o600)
            if previous is None:PAID_DROP.unlink(missing_ok=True)
            else:atomic(PAID_DROP,previous)
        elif current!=previous:
            raise ValueError('paid_policy_rollback_refused_drift')
        if pending.exists():
            run('systemctl','daemon-reload')
            run('systemctl','restart',PAID_UNIT)
        if paid_current()[1]!=record['before_digest']:
            raise ValueError('paid_policy_rollback_readback_failed')
        atomic(work/'paid-restored',b'yes\n',0o600)


def paid_apply(work,snapshot,expected_digest):
    if PAID_ROOT.is_symlink() or not PAID_ROOT.is_dir() or PAID_ROOT.stat().st_uid!=0 or PAID_ROOT.stat().st_mode&0o022:
        raise ValueError('unexpected_paid_runtime')
    if PAID_DROP.parent.is_symlink() or PAID_DROP.is_symlink():
        raise ValueError('unsafe_paid_dropin')
    raw,digest,count=source.decode_snapshot(snapshot,expected_digest)
    if count<500:raise ValueError('incomplete_shared_policy')
    with os.fdopen(os.open(PAID_ROOT/'.shared-policy.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600),'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        old,before_digest=paid_current()
        if set(json.loads(old))==set(json.loads(raw)):
            print('BY_PAID_POLICY_NOOP=true',flush=True)
            return
        previous=PAID_DROP.read_bytes() if PAID_DROP.exists() else None
        PAID_DROP.parent.mkdir(mode=0o755,exist_ok=True)
        atomic(work/'paid-transaction.json',json.dumps({'digest':digest,'before_digest':before_digest,
               'previous':previous.hex() if previous is not None else None}).encode(),0o600)
        timer='mnebydns-by-paid-policy-rollback-'+work.name.split('.')[-1]
        run('systemd-run','--unit='+timer,'--on-active=160s','/usr/bin/python3','-B',str(Path(__file__).resolve()),'paid-rollback',str(work))
        try:
            with decision_lock(work):
                if (work/'paid-restored').exists() or (work/'paid-recovery-pending').exists():
                    raise ValueError('paid_policy_already_rolled_back')
                candidate=PAID_ROOT/('policy-shared-'+digest+'.json')
                if candidate.is_symlink():raise ValueError('unsafe_paid_candidate')
                if candidate.exists() and candidate.read_bytes()!=raw:
                    raise ValueError('paid_candidate_digest_collision')
                if not candidate.exists():atomic(candidate,raw)
                atomic(PAID_DROP,paid_env(digest))
                run('systemctl','daemon-reload')
                run('systemctl','restart',PAID_UNIT)
            for _ in range(20):
                try:
                    if paid_current()==(raw,digest):
                        paid_denial()
                        break
                except (OSError,ValueError,subprocess.SubprocessError):
                    pass
                time.sleep(1)
            else:raise ValueError('paid_policy_live_verification_failed')
            with decision_lock(work):
                if (work/'paid-restored').exists() or (work/'paid-recovery-pending').exists():
                    raise ValueError('paid_policy_already_rolled_back')
                if PAID_DROP.read_bytes()!=paid_env(digest) or paid_current()!=(raw,digest):
                    raise ValueError('paid_policy_commit_refused_drift')
                atomic(work/'paid-accepted',b'yes\n',0o600)
        except BaseException:
            paid_rollback(work)
            raise
        run('systemctl','stop',timer+'.timer')
        print('BY_PAID_POLICY_COMMITTED=true rules='+str(count),flush=True)


def matches_policy(raw,expected):
    rules=json.loads(raw)
    if not isinstance(rules,list) or not all(isinstance(rule,str) for rule in rules):
        raise ValueError('invalid_by_policy')
    canonical=(json.dumps(sorted(set(rules)),separators=(',',':'),ensure_ascii=True)+'\n').encode()
    return hashlib.sha256(canonical).hexdigest()==expected


def main():
    if len(sys.argv)==3 and sys.argv[1] in ('check-owner','verify-by'):
        expected=sys.argv[2]
        if not re.fullmatch(r'[a-f0-9]{64}',expected):
            raise SystemExit(2)
        if not matches_policy(current_policy(UNIT,ROOT)[0],expected):
            raise SystemExit(3)
        if sys.argv[1]=='verify-by' and not matches_policy(paid_current()[0],expected):
            raise SystemExit(3)
        return
    if len(sys.argv)!=3 or sys.argv[1] not in ('apply','rollback','paid-apply','paid-rollback'):
        raise SystemExit(2)
    op,folder=sys.argv[1:]
    work=Path(folder)
    if not re.fullmatch(r'/var/lib/mnebydns/[.]by-policy[.][A-Za-z0-9]{8}',folder):
        raise SystemExit(2)
    if work.is_symlink() or work.stat().st_uid!=0 or stat.S_IMODE(work.stat().st_mode)!=0o700:
        raise SystemExit(2)
    if op=='rollback':
        rollback(work)
        return
    if op=='paid-rollback':
        paid_rollback(work)
        return
    if op=='paid-apply':
        paid_apply(work,(work/'snapshot.json').read_bytes(),(work/'expected').read_text().strip())
        return
    label=(work/'sni').read_text().strip()
    if not re.fullmatch(r'[a-z0-9]{12}',label):
        raise SystemExit(2)
    bundle=(work/'snapshot.json').read_bytes()
    expected=(work/'expected').read_text().strip()
    apply_transaction(work,bundle,expected,label)


if __name__=='__main__':
    try:
        main()
    except Exception as error:
        print('BY_POLICY_FAILURE_TYPE='+type(error).__name__,flush=True)
        if isinstance(getattr(error,'errno',None),int):
            print('BY_POLICY_FAILURE_ERRNO='+str(error.errno),flush=True)
        raise SystemExit(2)

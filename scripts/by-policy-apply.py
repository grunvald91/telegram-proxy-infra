#!/usr/bin/env python3
"""Transactionally load the active DE personal DNS policy into the BY listener."""
import fcntl
import grp
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import string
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


def probe(label,rules):
    sni=label+'.by.mnebyvpn.site'
    names=probe_names(rules)
    for begin in range(0,len(names),25):
        with tls('127.0.0.1',18857,sni) as sock:
            for name in names[begin:begin+25]:
                check_mapped(sock,name)
    with tls('127.0.0.1',18857,sni) as sock:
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


def main():
    # Activation is deliberately gated until the shared HTTPS SNI coverage and
    # an independent external rollback watchdog are verified.
    raise SystemExit('BY_POLICY_ACTIVATION_NOT_APPROVED')


def apply_transaction(snapshot, expected_digest):
    if ROOT.is_symlink() or not (ROOT/'committed').is_file():
        raise ValueError('unexpected_by_runtime')
    run('systemctl','is-active','--quiet',UNIT)
    if DROP.parent.is_symlink() or DROP.is_symlink():
        raise ValueError('unsafe_dropin_path')
    grant=ROOT/'grants.json'
    gid=grp.getgrnam('mnebydns-by-dot').gr_gid
    with os.fdopen(os.open(ROOT/'owner-issuance.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600),'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        history=grant.read_bytes()
        meta=grant.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=0 or meta.st_gid!=gid or stat.S_IMODE(meta.st_mode)!=0o640 or len(history)>2048:
            raise ValueError('invalid_by_grant_file')
        rows=json.loads(history)
        if not isinstance(rows,list) or len(rows)>1:
            raise ValueError('no_free_probe_slot')
        raw,digest,count=source.decode_snapshot(snapshot,expected_digest)
        if count<=len(source.BY_PILOT):
            raise ValueError('shared_policy_not_complete')
        rules=json.loads(raw)
        legacy=verify_legacy()
        now=time.time_ns()//1_000_000
        label=''.join(secrets.choice(string.ascii_lowercase+string.digits) for _ in range(12))
        probe_digest=hashlib.sha256(b'MNEBYVPN_BY_PERSONAL_DOT_V1\0'+label.encode()).hexdigest()
        candidate=ROOT/('policy-shared-'+digest+'.json')
        previous=DROP.read_bytes() if DROP.exists() else None
        DROP.parent.mkdir(mode=0o755,exist_ok=True)
        changed=False
        try:
            atomic(candidate,raw)
            atomic(grant,(json.dumps(rows+[{'digest':probe_digest,'issuedAt':now,'expiresAt':now+300000}])+'\n').encode(),0o640,gid)
            candidate_env=('[Service]\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_FILE='+str(candidate)+
                           '\nEnvironment=MNEBYDNS_BY_ROUTE_POLICY_SHA256='+digest+'\n').encode()
            changed=(candidate_env!=previous)
            if changed:
                atomic(DROP,candidate_env)
                run('systemctl','daemon-reload')
                run('systemctl','restart',UNIT)
            run('systemctl','is-active','--quiet',UNIT)
            probe(label,rules)
            if verify_legacy()!=legacy:
                raise ValueError('legacy_or_source_changed')
            print(f'BY_FULL_SHARED_POLICY_VERIFIED={count}',flush=True)
        except BaseException:
            if changed:
                if previous is None:
                    DROP.unlink(missing_ok=True)
                else:
                    atomic(DROP,previous)
                run('systemctl','daemon-reload')
                run('systemctl','restart',UNIT)
            raise
        finally:
            atomic(grant,history,0o640,gid)


if __name__=='__main__':
    main()

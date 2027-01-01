#!/usr/bin/env python3
"""Read-only verification of an independently signed protected backup manifest
and ciphertext. Does not decrypt, extract, upload, contact or restore anything.
"""
import argparse,base64,datetime as dt,hashlib,json,os,re,stat,subprocess,tempfile
from pathlib import Path
from clean_stage import no_duplicates
from fi_dns_signed_grants import utc_seconds
FIELDS={"schemaVersion","backupType","capturedAt","sourceIdentity","appCommit","infraCommit","postgresVersion","schemaMigration","ciphertextSha256","ciphertextBytes","encryptionFormat","recipientFingerprint","artifactId","signature"}
SHA=re.compile(r"[a-f0-9]{64}\Z")
GIT=re.compile(r"[a-f0-9]{40}\Z")
MAX=100*1024**3
def require(ok,msg):
    if not ok:raise ValueError(msg)
def transcript(m):
    require(type(m) is dict and set(m)==FIELDS and type(m["schemaVersion"]) is int and m["schemaVersion"]==1 and m["backupType"]=="postgresql-data" and m["encryptionFormat"]=="age-v1" and
        isinstance(m["sourceIdentity"],str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{3,63}",m["sourceIdentity"]) and
        all(isinstance(m[k],str) and GIT.fullmatch(m[k]) for k in ("appCommit","infraCommit")) and
        isinstance(m["postgresVersion"],str) and re.fullmatch(r"(?:1[4-9]|2[0-9])\.\d{1,3}",m["postgresVersion"]) and
        type(m["schemaMigration"]) is int and 1<=m["schemaMigration"]<=100000 and
        type(m["ciphertextBytes"]) is int and 256<=m["ciphertextBytes"]<=MAX and
        all(isinstance(m[k],str) and SHA.fullmatch(m[k]) for k in ("ciphertextSha256","recipientFingerprint")) and
        isinstance(m["artifactId"],str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{7,127}",m["artifactId"]),"Invalid protected backup manifest")
    utc_seconds(m["capturedAt"])
    return json.dumps(["MNEBYVPN_PROTECTED_BACKUP_V1",1,m["backupType"],m["capturedAt"],m["sourceIdentity"],m["appCommit"],m["infraCommit"],m["postgresVersion"],m["schemaMigration"],m["ciphertextSha256"],m["ciphertextBytes"],m["encryptionFormat"],m["recipientFingerprint"],m["artifactId"]],separators=(",",":"),ensure_ascii=True).encode()
def open_private(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077 and st.st_nlink==1 and 1<=st.st_size<=maximum,"Unprotected backup input")
        return fd,st
    except Exception:os.close(fd);raise
def read_private(path,maximum):
    fd,st=open_private(path,maximum)
    try:
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(maximum+1)
        require(len(raw)==st.st_size,"Backup input changed");return raw
    finally:os.close(fd)
def verify_manifest(m,key,pin,*,now,max_age_seconds):
    body=transcript(m)
    require(type(max_age_seconds) is int and 60<=max_age_seconds<=366*86400 and type(now) in (float,int) and
        0<=now-utc_seconds(m["capturedAt"])<=max_age_seconds,"Backup capture outside recovery age")
    public=read_private(key,100)
    require(isinstance(pin,str) and SHA.fullmatch(pin) and len(public)==44 and public.startswith(bytes.fromhex("302a300506032b6570032100")) and hashlib.sha256(public).hexdigest()==pin,"Unreviewed backup signer")
    sig=m["signature"]
    require(isinstance(sig,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",sig),"Missing backup signature")
    signature=base64.urlsafe_b64decode(sig+"==")
    require(len(signature)==64 and base64.urlsafe_b64encode(signature).decode().rstrip("=")==sig,"Noncanonical backup signature")
    with tempfile.TemporaryDirectory(prefix="backup-manifest-verify-") as folder:
        p=Path(folder);(p/"msg").write_bytes(body);(p/"sig").write_bytes(signature);(p/"pub.der").write_bytes(public)
        subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-inkey",str(p/"pub.der"),"-keyform","DER","-rawin","-in",str(p/"msg"),"-sigfile",str(p/"sig")],check=True,capture_output=True,timeout=5)
    return body
def verify_ciphertext(path,m):
    fd,st=open_private(path,MAX)
    try:
        require(st.st_size==m["ciphertextBytes"],"Ciphertext size mismatch")
        h=hashlib.sha256();total=0
        with os.fdopen(fd,"rb",closefd=False) as f:
            header=f.readline(64);require(header==b"age-encryption.org/v1\n","Expected nonarmored age v1 ciphertext")
            h.update(header);total+=len(header)
            for chunk in iter(lambda:f.read(1024*1024),b""):
                h.update(chunk);total+=len(chunk);require(total<=st.st_size,"Ciphertext grew")
        end=os.fstat(fd);require(total==st.st_size and end.st_size==st.st_size and end.st_mtime_ns==st.st_mtime_ns and end.st_ctime_ns==st.st_ctime_ns and h.hexdigest()==m["ciphertextSha256"],"Ciphertext digest mismatch")
    finally:os.close(fd)
def verify(manifest,ciphertext,key,pin,expected_app,expected_infra,expected_recipient,*,now,max_age_seconds,min_schema):
    m=json.loads(read_private(manifest,10000),object_pairs_hook=no_duplicates)
    body=verify_manifest(m,key,pin,now=now,max_age_seconds=max_age_seconds)
    require(m["appCommit"]==expected_app and m["infraCommit"]==expected_infra and m["recipientFingerprint"]==expected_recipient and type(min_schema) is int and m["schemaMigration"]>=min_schema,"Backup provenance or schema is not approved")
    verify_ciphertext(ciphertext,m)
    return {"manifestSha256":hashlib.sha256(body).hexdigest(),"ciphertextVerified":True,"schemaMigration":m["schemaMigration"],"decryptionPerformed":False,"restoreVerified":False}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("manifest","ciphertext","signer-key"):p.add_argument("--"+k,required=True,type=Path)
    for k in ("signer-sha256","app-commit","infra-commit","recipient-fingerprint"):p.add_argument("--"+k,required=True)
    p.add_argument("--max-age-seconds",type=int,default=86400);p.add_argument("--min-schema",required=True,type=int);a=p.parse_args()
    try:
        print(json.dumps(verify(a.manifest,a.ciphertext,a.signer_key,a.signer_sha256,a.app_commit,a.infra_commit,a.recipient_fingerprint,
             now=dt.datetime.now(dt.timezone.utc).timestamp(),max_age_seconds=a.max_age_seconds,min_schema=a.min_schema),sort_keys=True));return 0
    except Exception:print("PROTECTED_BACKUP_VERIFICATION_BLOCKED=true");return 2
if __name__=="__main__":raise SystemExit(main())

#!/usr/bin/env python3
"""Reconcile current shared DNS policy using the established guarded runtime adapters."""
from __future__ import annotations
import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile

HERE=Path(__file__).resolve().parent
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,HERE/filename)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

shared=load("shared","mnebydns-shared-policy-sync.py")
owner=load("owner","mnebydns-owner-domain-controller-20261110.py")
personal=load("personal","mnebydns-google-de-personal.py")

def require(ok,reason):
    if not ok:raise RuntimeError(reason)

def read_core():
    require(owner.live_checkpoint_unchanged(),"source_checkpoint_not_confirmed")
    code="import sys;sys.stdout.buffer.write(open(sys.argv[1],'rb').read().hex().encode())"
    raw=bytes.fromhex(owner.ssh("de",shlex.join(["python3","-c",code,"/opt/mnebydns-dot/Corefile"]),40))
    require(owner.live_checkpoint_unchanged(),"source_checkpoint_changed")
    return raw

def snapshot():
    first=read_core()
    result=shared.compile_snapshot(first)
    require(shared.sha(read_core())==result["core_sha256"],"source_changed_during_compile")
    return result

def assert_source(snap):
    require(shared.sha(read_core())==snap["core_sha256"],"source_changed_before_apply")

def ru_archive(files):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w") as archive:
        for name,value in files.items():
            info=tarfile.TarInfo(name);info.size=len(value);info.mode=0o600
            archive.addfile(info,io.BytesIO(value))
    return stream.getvalue()

def ru(command,files=None,timeout=60):
    args=["sshpass","-e","ssh","-T","-F","/dev/null","-o","ConnectTimeout=12",*owner.SSH_TRUST,"root@"+owner.RU,command]
    return owner.cmd(args,os.environ["RU_PASS"],timeout=timeout,
                     input_bytes=ru_archive(files) if files else None)

PRIMARY="mnebydns-personal-dot-private"
FALLBACK="mnebydns-personal-dot"

def read_active(service=PRIMARY, *, before_update=False):
    require(service in (PRIMARY,FALLBACK),"unknown_personal_consumer")
    suffix=" --legacy" if service==FALLBACK else ""
    if service==FALLBACK and before_update:
        suffix=" --inspect-legacy"
    bundle=json.loads(ru('set -eu; umask 077; w=$(mktemp -d); trap "rm -rf -- $w" EXIT; tar -xf - -C "$w"; python3 -B "$w/by-policy-source.py" --export-to-protected-transport'+suffix,
        {name:(HERE/name).read_bytes() for name in ("by-policy-source.py","mnebydns-google-de-personal.py")}))
    raw=base64.b64decode(bundle["policy"],validate=True)
    require(shared.sha(raw)==bundle["sha256"],"active_policy_digest_mismatch")
    return json.loads(raw)

def reconcile_personal(snap,service=PRIMARY):
    require(service in (PRIMARY,FALLBACK),"unknown_personal_consumer")
    assert_source(snap)
    existing=read_active(service,before_update=True)
    delta=shared.policy_delta(existing,snap)
    if not delta["changed"]:
        print("SHARED_RU_PERSONAL_NOOP="+service,flush=True)
        return
    run_id=os.environ["GITHUB_RUN_ID"];attempt=os.environ["GITHUB_RUN_ATTEMPT"]
    require(re.fullmatch(r"[1-9][0-9]{8,12}",run_id) and re.fullmatch(r"[1-9][0-9]{0,2}",attempt),"invalid_work_id")
    work=Path("/var/lib/mnebydns-google-de-refresh")/(run_id+"-"+attempt+("-legacy" if service==FALLBACK else ""))
    payload=shared.canonical_json({"rules":shared.personal_rules(snap["catalog"]),
        "policy_sha256":snap["policy_sha256"],"core_sha256":snap["core_sha256"],
        "service":service})
    # Existing immutable backup and rollback mechanism owns all runtime writes.
    command=("set -eu; umask 077; root="+shlex.quote(str(work.parent))+
             "; test ! -L \"$root\"; install -d -m 700 \"$root\"; test \"$(stat -c %u \"$root\")\" = 0; "+
             "mkdir -m 700 "+shlex.quote(str(work))+"; tar -xf - -C "+shlex.quote(str(work)))
    ru(command,{"source.json":payload,"mnebydns-google-de-personal.py":(HERE/"mnebydns-google-de-personal.py").read_bytes()})
    assert_source(snap)
    output=ru(shlex.join(["python3","-B",str(work/"mnebydns-google-de-personal.py"),"refresh",str(work)]),timeout=150)
    require("SHARED_PERSONAL_COMMITTED=true" in output or "SHARED_PERSONAL_NOOP=true" in output,"ru_release_not_acknowledged")
    assert_source(snap)
    require(not shared.policy_delta(read_active(service),snap)["changed"],"ru_policy_readback_mismatch")
    print("SHARED_RU_PERSONAL_VERIFIED="+service,flush=True)

def reconcile_ru(snap):
    # The fallback must receive the same version; fail over must not resurrect stale rules.
    for service in (PRIMARY,FALLBACK):
        reconcile_personal(snap,service)
    verify_ru(snap)

def verify_ru(snap):
    assert_source(snap)
    for service in (PRIMARY,FALLBACK):
        require(not shared.policy_delta(read_active(service),snap)["changed"],"ru_final_readback_mismatch")
    print("SHARED_RU_ALL_PERSONAL_VERIFIED=true",flush=True)

def main():
    if len(sys.argv)!=3 or sys.argv[1] not in ("inspect","apply-ru","verify-ru"):raise SystemExit(2)
    if sys.argv[1]=="inspect":
        snap=snapshot()
        delta=shared.policy_delta(read_active(),snap)
        shared.snapshot_files(snap,Path(sys.argv[2]))
        print("SHARED_AUTOSYNC_SOURCE",json.dumps({"rules":len(shared.personal_rules(snap["catalog"])),
             "sha256":snap["policy_sha256"],"sites":shared.covered(snap["catalog"],"a.b.chatgpt.site")}),flush=True)
        print("SHARED_AUTOSYNC_RU_DIFF",json.dumps({"add":len(delta["added"]),"remove":len(delta["removed"])}),flush=True)
    else:
        snap=shared.validate_snapshot(json.loads(Path(sys.argv[2]).read_bytes()))
        if sys.argv[1]=="verify-ru":verify_ru(snap)
        else:reconcile_ru(snap)
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"],"a") as out:out.write("policy_sha256="+snap["policy_sha256"]+"\n")

if __name__=="__main__":main()

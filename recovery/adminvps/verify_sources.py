#!/usr/bin/env python3
"""Verify inventory paths against pinned Git objects; no server/filesystem exports."""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess


def git(repo, *args):
    return subprocess.check_output(['git','-C',str(repo),*args],timeout=30)


def verify(lock, infra, app):
    if lock.get('schema_version') != 1 or lock.get('application_repository') != 'grunvald91/Mnebyvpn':
        raise ValueError('Wrong source lock')
    refs = {k: lock[k+'_baseline' if k=='infra' else 'application_commit'] for k in ('infra','app')}
    if not all(isinstance(v,str) and re.fullmatch('[a-f0-9]{40}',v) for v in refs.values()):
        raise ValueError('Exact Git commit required')
    if git(app,'rev-parse','HEAD').decode().strip() != refs['app']:
        raise ValueError('Application checkout differs from pinned source')
    git(infra,'merge-base','--is-ancestor',refs['infra'],'HEAD')
    result={}
    for phase, files in lock['phases'].items():
        result[phase]={}
        for key, repo in (('infra',infra),('app',app)):
            files_for_repo={}
            for p in files[key]:
                if not isinstance(p,str) or pathlib.PurePosixPath(p).is_absolute() or '..' in pathlib.PurePosixPath(p).parts or not re.fullmatch(r'[A-Za-z0-9_./-]+',p):
                    raise ValueError('Invalid locked path')
                if p in files_for_repo:
                    raise ValueError('Repeated locked path')
                b=git(repo,'show',refs[key]+':'+p)
                files_for_repo[p]=hashlib.sha256(b).hexdigest()
            result[phase][key]=files_for_repo
    return {'commits':refs,'files':result,'source_only':True,'production_ready':False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lock',type=pathlib.Path,required=True)
    p.add_argument('--infra',type=pathlib.Path,required=True)
    p.add_argument('--app',type=pathlib.Path,required=True)
    a=p.parse_args()
    print(json.dumps(verify(json.loads(a.lock.read_text()),a.infra,a.app),sort_keys=True))

if __name__=='__main__': main()

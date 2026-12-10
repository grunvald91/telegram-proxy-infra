#!/usr/bin/env python3
"""Preserve the existing owner's Belarus hostname as a single pinned grant."""
from datetime import datetime
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path('/var/lib/mnebydns/by-de89-owner-v1')
GRANTS = ROOT / 'grants.json'
OWNER_CREDENTIAL = ROOT / 'owner-permanent.digest'
SOURCE = ROOT / 'source/apps/service/src/belarus-personal-dot-pilot.ts'
OWNER_SOURCE = SOURCE.with_name('belarus-personal-dot-owner-permanent.ts')
NODE = ROOT / 'source/.by-node22'
START = ROOT / 'start-permanent-owner'
UNIT = 'mnebydns-by-dot.service'
DROP = Path('/etc/systemd/system') / (UNIT + '.d') / '90-permanent-owner.conf'
BASELINE = '8c556fe0d03c395b815a4ca3fc0f7d6c113c4a57d025ccd3cdc0a62341955e8f'
ISSUED = int(datetime.fromisoformat('2026-12-09T08:13:07.679+00:00').timestamp() * 1000)
DAY = 86400000
DIGEST = re.compile(r'[a-f0-9]{64}')
OVERRIDE = f"""[Service]
LoadCredential=by-owner-permanent:{OWNER_CREDENTIAL}
ExecStart=
ExecStart={START}
""".encode()


class Blocked(ValueError): pass


def require(condition, label):
    if not condition:
        raise Blocked(label)


def run(*command, timeout=20):
    return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                          check=True, timeout=timeout).stdout


def protected(path, limit, mode=None, group=None):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and not info.st_mode & 0o022 and 0 < info.st_size <= limit
            and (mode is None or stat.S_IMODE(info.st_mode) == mode)
            and (group is None or info.st_gid == group), 'UNTRUSTED_EXISTING_FILE')
    return path.read_bytes()


def write(path, data, mode, group=0):
    require(not path.is_symlink(), 'UNEXPECTED_SYMLINK')
    fd, name = tempfile.mkstemp(prefix='.owner-by-', dir=path.parent)
    try:
        os.fchown(fd, 0, group)
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(name).unlink(missing_ok=True)


def install(path, data, mode):
    if path.exists() or path.is_symlink():
        require(protected(path, 50000, mode) == data, 'PREVIOUS_DEPLOYMENT_DRIFT')
    else:
        write(path, data, mode)


def patch_source(raw):
    require(hashlib.sha256(raw).hexdigest() == BASELINE, 'PILOT_SOURCE_DRIFT')
    text = raw.decode()
    declaration = 'export function createConfiguredBelarusPilot(env=process.env){'
    lookup = "lookupByDigest:lookupBelarusPilotGrant(required(env,'MNEBYDNS_BY_GRANT_FILE')),"
    require(text.count(declaration) == text.count(lookup) == 1, 'PILOT_SOURCE_ANCHOR')
    code = """export function createPermanentOwnerLookup(
  ownerDigest:string, temporaryFile:string, clock=Date.now,
){
  if(ownerDigest.length!==64||!DIGEST.test(ownerDigest))
    throw Error('Invalid pinned Belarus owner digest');
  const temporary=lookupBelarusPilotGrant(temporaryFile,clock);
  return async(digest:string):Promise<string>=>digest===ownerDigest
    ? 'ALLOWED_BY_DIRECT'
    : temporary(digest);
}
"""
    text = text.replace(declaration, code+declaration)
    return text.replace(lookup, """lookupByDigest:createPermanentOwnerLookup(
      file(env,'MNEBYDNS_BY_OWNER_CREDENTIAL').toString('ascii').replace(/\\n$/,''),
      required(env,'MNEBYDNS_BY_GRANT_FILE'),
    ),""").encode()


def rows_for(probe, gid):
    rows = json.loads(protected(GRANTS, 2048, 0o640, gid))
    require(isinstance(rows, list) and len(rows) in (1, 2), 'UNEXPECTED_GRANTS')
    row = rows[0]
    require(isinstance(row, dict) and set(row) == {'digest', 'issuedAt', 'expiresAt'}
            and isinstance(row['digest'], str) and DIGEST.fullmatch(row['digest'])
            and row['issuedAt'] == ISSUED and row['expiresAt'] == ISSUED+DAY
            and row['digest'] != probe, 'EXISTING_OWNER_GRANT_NOT_CONFIRMED')
    if len(rows) == 2:
        require(isinstance(rows[1], dict) and rows[1].get('digest') == probe,
                'OTHER_GRANT_CHANGE_IN_PROGRESS')
    return rows


def write_grants(rows, gid):
    write(GRANTS, (json.dumps(rows)+'\n').encode(), 0o640, gid)


def running():
    run('systemctl','is-active','--quiet',UNIT)
    require(run('systemctl','is-enabled',UNIT).strip() == b'enabled', 'OWNER_BOOT_LINK_MISSING')


def verify_loaded(gid):
    running()
    require(protected(DROP, 4096, 0o644) == OVERRIDE, 'PERMANENT_OVERRIDE_DRIFT')
    loaded = run('systemctl','show','-p','ExecStart','--value',UNIT)
    require(bytes(START) in loaded, 'OLD_OWNER_EXECSTART')
    # The host derives this value from the proven owner's original grant.
    # This verifies the actual installed lookup without returning any hash.
    code = f"""
      import {{readFileSync}} from 'node:fs';
      import {{createPermanentOwnerLookup}} from '{OWNER_SOURCE.as_uri()}';
      const [old]=JSON.parse(readFileSync('{GRANTS}','utf8'));
      const retained=readFileSync('{OWNER_CREDENTIAL}','utf8').trim();
      if(old.digest!==retained||old.expiresAt>Date.now())process.exit(2);
      const lookup=createPermanentOwnerLookup(retained,'{GRANTS}',()=>old.expiresAt+8640000000);
      if(await lookup(retained)!=='ALLOWED_BY_DIRECT'||
         await lookup('0'.repeat(64))!=='DENY_UNKNOWN')process.exit(3);
    """
    protected(OWNER_CREDENTIAL, 128, 0o600)
    run(str(NODE),'--experimental-strip-types','--input-type=module','-e',code)
    require(GRANTS.stat().st_gid == gid, 'OWNER_GRANT_GROUP_DRIFT')


def main(op, probe):
    require(os.geteuid() == 0 and op in ('prepare', 'commit', 'rollback')
            and DIGEST.fullmatch(probe), 'INVALID_INVOCATION')
    require(b'89.125.90.101/' in run('ip','-o','-4','address','show'), 'WRONG_HOST')
    require(ROOT.is_dir() and not ROOT.is_symlink(), 'OWNER_ROOT_MISSING')
    protected(ROOT/'committed', 16) if (ROOT/'committed').stat().st_size else None
    require((ROOT/'committed').is_file() and not (ROOT/'committed').is_symlink(), 'PILOT_NOT_COMMITTED')
    gid = grp.getgrnam('mnebydns-by-dot').gr_gid
    fd = os.open(ROOT/'owner-issuance.lock', os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd, 'w') as hold:
        fcntl.flock(hold, fcntl.LOCK_EX|fcntl.LOCK_NB)
        rows = rows_for(probe, gid)
        if op == 'rollback':
            # Roll back only a deployment that still contains this run's probe.
            if len(rows) != 2:
                return
            write_grants(rows[:1], gid)
            if DROP.exists():
                require(protected(DROP, 4096, 0o644) == OVERRIDE, 'REFUSE_FOREIGN_OVERRIDE')
                DROP.unlink()
                run('systemctl','daemon-reload')
                run('systemctl','restart',UNIT,timeout=30)
            print('BY_OWNER_ROLLBACK=RESTORED', flush=True)
            return
        if op == 'commit':
            require(len(rows) == 2, 'PROBE_NOT_STAGED')
            verify_loaded(gid)
            write_grants(rows[:1], gid)
            print('BY_OWNER_PERMANENT=SAME_ADDRESS_ENABLED_WITHOUT_EXPIRY', flush=True)
            return

        require(time.time_ns()//1000000 >= rows[0]['expiresAt'], 'PREVIOUS_OWNER_GRANT_STILL_ACTIVE')
        run('systemctl','is-active','--quiet','mnebydns-personal-sni-stream.service')
        run('systemctl','is-active','--quiet','mnebydns-by-de-customer.service')
        require(run('systemctl','is-enabled',UNIT).strip() == b'enabled', 'OWNER_BOOT_LINK_MISSING')
        print('BY_OWNER_PREVIOUS_ACCESS=EXPIRED_2026-12-10T08:13:07Z', flush=True)
        install(OWNER_SOURCE, patch_source(protected(SOURCE, 50000)), 0o644)
        install(OWNER_CREDENTIAL, (rows[0]['digest']+'\n').encode(), 0o600)
        start = f"""#!/bin/sh
set -eu
export MNEBYDNS_BY_TLS_KEY_FILE="$CREDENTIALS_DIRECTORY/by-key"
export MNEBYDNS_BY_OWNER_CREDENTIAL="$CREDENTIALS_DIRECTORY/by-owner-permanent"
exec {NODE} --experimental-strip-types {OWNER_SOURCE}
"""
        install(START, start.encode(), 0o755)
        DROP.parent.mkdir(mode=0o755, exist_ok=True)
        require(not DROP.parent.is_symlink(), 'UNTRUSTED_DROPIN_DIR')
        now = time.time_ns()//1000000
        write_grants([rows[0], {'digest':probe,'issuedAt':now,'expiresAt':now+150000}],gid)
        install(DROP, OVERRIDE, 0o644)
        run('systemctl','daemon-reload')
        run('systemctl','restart',UNIT,timeout=35)
        verify_loaded(gid)
        print('BY_OWNER_PERMANENT=PINNED_GRANT_LOADED_AFTER_RESTART',flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        # Keep actual grant hashes and file contents out of logs.
        step = str(error) if isinstance(error, Blocked) else type(error).__name__
        if isinstance(error, subprocess.CalledProcessError):
            step+= '_'+Path(error.cmd[0]).name
        print('BY_OWNER_PERMANENT_BLOCKED='+step, file=sys.stderr)
        sys.exit(2)

"""Replace the core of the two pinned RU188 DoT gateways, retaining each predecessor."""
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys

ROOT = Path('/var/lib/mnebydns-regional-egress')
CORE = '/srv/mnebyvpn/packages/dns-policy/src/personal-dot-gateway-core.ts'
RELEASE = '71185abe28ac732efd02c032ee70c2489f71361c1d5f454c25c30a178e450da0'
OLD = {'legacy': 'dd0a74a902c1e951a37d061a4b0aab7d0bc08aa69cce83187947cd1db36e52b0',
       'private': 'b19da0fd3a0a33eeed1e7b20f11e2c69f46e802da9fdaa35ceaca62d9d4c2518'}
DOT = 'MNEBYDNS_PERSONAL_DOT_'


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def module(file):
    path = Path(__file__).with_name(file)
    spec = importlib.util.spec_from_file_location(path.stem, path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


d = module('mnebydns-google-de-personal.py')
probe = module('mnebydns-owner-video-private-rollout-20261117.py')


def fingerprint(cid):
    cmd = ['docker', 'exec', cid, 'node', '-e',
           "process.stdout.write(require('crypto').createHash('sha256').update(require('fs').readFileSync(process.argv[1])).digest('hex'))", CORE]
    return subprocess.check_output(cmd, timeout=15, stderr=subprocess.DEVNULL).decode()


def functional(cid):
    test = """
      const m=await import(process.argv[1]);
      const wire=Buffer.from('0001010000010000000000000667656d696e6906676f6f676c6503636f6d0000010001','hex');
      const sni='aaaaaaaaaaaa.dns.mnebyvpn.site';
      const fail=()=>{throw Error('forbidden upstream')};
      let direct=0;
      const run=(kind, classify)=>m.resolvePersonalDnsWithSettlement(sni,wire,classify,
        async()=>kind,fail,fail,async()=>{direct++;return wire;});
      const denied=await run('DENY_QUOTA',()=> 'premium');
      const unknown=await run('RESERVED',fail);
      if((denied[3]&15)!==2||(unknown[3]&15)!==2||direct)throw Error('premium fallback');
      await run('DENY_QUOTA',()=> 'direct');
      if(direct!==1)throw Error('ordinary DNS');
    """
    d.docker('exec', cid, 'node', '--experimental-strip-types', '--input-type=module', '-e', test, CORE)


def owner_dns(ip, port):
    label = secrets.token_hex(6)
    row, _ = probe.one_record(label, 'smart_dns')
    try:
        for domain in ('gemini.google.com', 'chatgpt.com'):
            code, ips = probe.dns_query(ip, port, label, domain)
            require(code == 0 and set(ips) == {'188.120.254.223'}, 'owner_dns_mapping_' + domain)
        code, ips = probe.dns_query(ip, port, label, 'example.org')
        require(code == 0 and ips and '188.120.254.223' not in ips, 'ordinary_dns_failed')
    finally:
        probe.owner_database("DELETE FROM owner_dns_links WHERE id='" + row + "' AND owner_telegram_id=" + str(probe.TEST_OWNER_ID))
    print('authenticated owner DoT: gemini.google.com + chatgpt.com -> RU188; ordinary DNS OK', flush=True)


def verify(cid, env, mode):
    d.health(env)
    require(fingerprint(cid) == RELEASE, 'runtime_digest')
    functional(cid)
    if mode == 'private':
        owner_dns(env[DOT+'BIND_IP'], int(env[DOT+'PORT']))


def create(original, source, name, staging):
    config = copy.deepcopy(original['Config'])
    config['Image'] = original['Image']
    hc = copy.deepcopy(original['HostConfig'])
    target = {'Type': 'bind', 'Source': str(source), 'Target': CORE, 'ReadOnly': True}
    hc['Mounts'] = (hc.get('Mounts') or []) + [target]
    if staging:
        with socket.socket() as a, socket.socket() as b:
            for sock in (a, b):
                sock.bind(('127.0.0.1', 0))
            env = d.records(config)
            env.update({DOT+'BIND_IP': '127.0.0.1', DOT+'PORT': str(a.getsockname()[1]),
                        DOT+'HEALTH_PORT': str(b.getsockname()[1])})
            config['Env'] = [k+'='+v for k,v in env.items()]
        hc['RestartPolicy'] = {'Name':'no', 'MaximumRetryCount':0}
    cid = d.pinned(d.engine('POST','/containers/create?name='+name,dict(config, HostConfig=hc),(201,))['Id'])
    try:
        obj = d.inspect(cid)
        require(obj['Image']==original['Image'] and d.records(obj['Config'])==d.records(config), 'config_drift')
        for key in ('CapDrop','SecurityOpt','Binds','ReadonlyRootfs','NetworkMode','RestartPolicy','PidsLimit','Memory'):
            require(obj['HostConfig'].get(key)==hc.get(key), 'host_config_drift_'+key)
        mounts = d.mounts(obj)
        require([m for m in mounts if m['Destination']!=CORE]==d.mounts(original), 'mount_drift')
        require(any(m['Destination']==CORE and m['Source']==str(source) and not m['RW'] for m in mounts),'release_mount')
        return cid, d.records(config)
    except BaseException:
        d.docker('rm', cid)
        raise


def main():
    action, mode, tag = sys.argv[1:]
    require(mode in OLD and re.fullmatch(r'[0-9]+-[0-9]+',tag) and os.getuid()==0,'bad_invocation')
    work = ROOT/tag
    require(work==Path(__file__).resolve().parent and work.stat().st_mode & 0o077 == 0, 'workdir')
    name = 'mnebydns-personal-dot' + ('-private' if mode=='private' else '')
    state = work/(mode+'.json')
    done = work/(mode+'.ok')
    unit = 'personal-dns-core-'+mode+'-'+tag
    source = work/'personal-dot-gateway-core.ts'
    def restore(old, new):
        obj = d.inspect(name,optional=True)
        require(not obj or obj['Id'] in (old,new), 'rollback_container_changed')
        if d.inspect(new,optional=True):
            d.docker('rm','-f',new)
        before = d.inspect(old)
        if before['Name']!='/'+name:
            d.docker('rename',old,name)
        if not before['State']['Running']:
            d.docker('start',old)
        d.health(d.records(before['Config']))
        print(mode, 'previous gateway restored',flush=True)
    with (d.WORK_ROOT/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if action in ('commit','rollback'):
            if done.exists():
                return
            old,new = map(d.pinned,json.loads(state.read_text()))
            if action=='rollback':
                restore(old,new)
                return
            require(d.inspect(name)['Id']==new and d.inspect(new)['State']['Running'], 'commit_drift')
            done.touch(exist_ok=False)
            subprocess.run(['systemctl','stop',unit+'.timer'],check=True,timeout=15)
            print(mode, 'committed; previous gateway retained',flush=True)
            return
        require(action=='switch' and not state.exists(),'transaction_exists')
        original = d.inspect(name)
        old = d.pinned(original['Id'])
        env = d.records(original['Config'])
        require(original['State']['Running'] and original['HostConfig']['NetworkMode']=='host' and
                original['HostConfig']['ReadonlyRootfs'] and not original['HostConfig']['AutoRemove'], 'unexpected_gateway')
        old_digest = fingerprint(old)
        if old_digest==RELEASE:
            verify(old,env,mode)
            done.touch()
            print(mode,'already running verified release',flush=True)
            return
        require(old_digest==OLD[mode] and not any(m['Destination']==CORE for m in original['Mounts']), 'unexpected_old_digest_or_mount')
        require(hashlib.sha256(source.read_bytes()).hexdigest()==RELEASE,'source_digest')
        d.health(env)
        canary, staged_env = create(original,source,name+'-test-'+tag,True)
        try:
            d.docker('start',canary)
            verify(canary,staged_env,mode)
            print(mode,'isolated gateway ready; denial SERVFAIL; ordinary lookup enabled',flush=True)
        finally:
            d.docker('rm','-f',canary)
        new, live_env = create(original,source,name+'-ready-'+tag,False)
        try:
            state.write_text(json.dumps([old,new]))
            subprocess.run(['systemd-run','--quiet','--unit='+unit,'--on-active=6min',sys.executable,'-B',
                            __file__,'rollback',mode,tag],check=True,timeout=20)
        except BaseException:
            d.docker('rm',new)
            raise
        try:
            d.docker('stop','-t','8',old)
            d.docker('rename',old,name+'-before-core-'+tag)
            d.docker('rename',new,name)
            d.docker('start',new)
            verify(new,live_env,mode)
            print(mode,'active release verified',RELEASE,flush=True)
        except BaseException:
            restore(old,new)
            raise


if __name__=='__main__':
    main()

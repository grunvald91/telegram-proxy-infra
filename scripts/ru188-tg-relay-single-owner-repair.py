#!/usr/bin/env python3
"""Guarded repair of the single RU188 tg-relay ownership conflict. No peer/config updates."""
import fcntl, json, os, pathlib, re, signal, socket, subprocess, sys, time
OLD='wg-quick@tg-relay.service'; NEW='mneby-awg-tg-relay.service'; LINK='tg-relay'
DE_PUBLIC='89.125.90.101'; RU_PUBLIC='188.120.254.223'; DE_PEER='10.66.77.1'; RU_PEER='10.66.77.2'

def out(k,v): print(k+'='+json.dumps(v,sort_keys=True,separators=(',',':')),flush=True)
class Guard(Exception): pass

def require(ok,label):
    if not ok: raise Guard(label)

def run(*a,timeout=25,check=True):
    try: p=subprocess.run(a,capture_output=True,text=True,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired): raise Guard('command_unavailable:'+a[0]) from None
    if check and p.returncode: raise Guard('command_failed:'+':'.join(a[:3]))
    return p.returncode,p.stdout.strip()

def show(unit,*fields):
    _,s=run('systemctl','show',unit,*sum((['-p',f] for f in fields),[]));return dict(x.split('=',1) for x in s.splitlines() if '=' in x)

def enabled(unit):return run('systemctl','is-enabled',unit,check=False)[1]
def active(unit):return show(unit,'ActiveState').get('ActiveState')
def linkkind():
    rc,s=run('ip','-d','-j','link','show','dev',LINK,check=False)
    return json.loads(s)[0].get('linkinfo',{}).get('info_kind','unknown') if rc==0 else 'absent'
def route(ip):
    _,s=run('ip','-j','route','get',ip);r=json.loads(s)[0];return {k:r.get(k) for k in ('dev','gateway','prefsrc')}
def ping(ip):
    rc,s=run('ping','-n','-q','-c','5','-i','0.3','-W','2',ip,timeout=12,check=False);m=re.search(r'(\d+) packets transmitted, (\d+) received',s)
    count=int(m[2]) if m else 0;out('PING_'+ip,{'rc':rc,'received':count,'sent':5});return count

def hook_safe(h):
    # Match the known legacy policy only, not arbitrary pre/post shell hooks.
    for seg in h.split(';'):
        seg=seg.strip()
        if not seg:continue
        seg=re.sub(r'\s*\|\|\s*true\s*$','',seg)
        if seg in ('ip route flush table 51820','ip rule del fwmark 0x77 table 51820'):continue
        if re.fullmatch(r'iptables -t (?:nat|mangle) -D (?:POSTROUTING|PREROUTING|OUTPUT|FORWARD) [A-Za-z0-9._/%! ,:-]+',seg) and ('0x77' in seg or '%i' in seg):continue
        return False
    return True

def preflight():
    states={OLD:{'active':active(OLD),'enabled':enabled(OLD)},NEW:{'active':active(NEW),'enabled':enabled(NEW)},'link':linkkind()};out('RU_PRE_STATE',states)
    # Repeated repair is verification-only if already in desired state.
    if states[OLD]['enabled']=='masked' and states[OLD]['active']=='inactive' and states[NEW]['active']=='active' and states[NEW]['enabled']=='enabled' and states['link']=='tun':return 'already_healthy',states
    require(states[OLD]['active'] in ('active','failed','inactive') and states[OLD]['enabled']=='enabled','unexpected_legacy_service_state')
    require(states[NEW]['active'] in ('failed','inactive') and states[NEW]['enabled']=='disabled','unexpected_awg_service_state')
    require(states['link']=='wireguard','wrong_interface_owner')
    require(route(DE_PEER)['dev']==LINK and route(DE_PUBLIC)['dev']!=LINK,'unexpected_peer_or_public_route')
    old=show(OLD,'FragmentPath','DropInPaths','ExecStart','ExecStop','RequiredBy','BoundBy','ConsistsOf','RequisiteOf','WantedBy')
    new=show(NEW,'LoadState','Requires','Requisite','BindsTo','Wants','FragmentPath','DropInPaths')
    dependents={k:old.get(k,'').split() for k in ('RequiredBy','BoundBy','ConsistsOf','RequisiteOf','WantedBy')}
    out('RU_LEGACY_REVERSE_DEPS',dependents)
    out('RU_AWG_START_DEPS',{k:new.get(k,'').split() for k in ('Requires','Requisite','BindsTo','Wants')})
    require(new.get('LoadState')=='loaded','awg_unit_missing')
    require(not any(OLD in new.get(k,'').split() for k in ('Requires','Requisite','BindsTo','Wants')),'awg_directly_depends_on_legacy')
    hard=set().union(*(set(dependents[k]) for k in ('RequiredBy','BoundBy','ConsistsOf','RequisiteOf')))
    # A hard dependency must be reviewed before masking; do not stop its unit.
    require(not hard,'hard_legacy_reverse_dependency')
    require(re.search(r'argv\[\]=/usr/(?:local/)?bin/wg-quick up tg-relay(?:\s*;|\s*})',old.get('ExecStart','')) and re.search(r'argv\[\]=/usr/(?:local/)?bin/wg-quick down tg-relay(?:\s*;|\s*})',old.get('ExecStop','')),'nonstandard_legacy_exec')
    p=pathlib.Path('/etc/wireguard/tg-relay.conf'); require(p.is_file(),'legacy_config_missing')
    values={}
    for line in p.read_text(errors='replace').splitlines():
        k,sep,v=line.partition('='); k=k.strip()
        if sep and k in ('Table','PreDown','PostDown'):values.setdefault(k,[]).append(v.strip())
    require(values.get('Table')==['off'],'unexpected_legacy_routing_table')
    require(all(hook_safe(h) for k in ('PreDown','PostDown') for h in values.get(k,[])),'legacy_down_hook_outside_reviewed_scope')
    out('RU_LEGACY_DOWN_SCOPE','table_51820_mark_0x77_only')
    # Never enumerate or output keys. The interface must have exactly the legacy peer.
    _,hs=run('wg','show',LINK,'latest-handshakes');require(len(hs.splitlines())==1,'unexpected_legacy_peer_count')
    return 'repair',states

def verify(public_before):
    require(active(OLD)=='inactive' and enabled(OLD)=='masked','legacy_not_masked_and_inactive')
    require(active(NEW)=='active' and enabled(NEW)=='enabled','awg_not_enabled_and_active')
    require(linkkind()=='tun','awg_tun_not_present')
    require(route(DE_PEER)['dev']==LINK,'unexpected_private_route')
    require(route(DE_PUBLIC)==public_before,'public_route_changed')
    # Permit the userspace tunnel brief settling period; bounded 3 trials.
    for n in range(3):
        if ping(DE_PEER)>=4:break
        time.sleep(2)
    else:raise Guard('peer_ping_failed')
    with socket.create_connection((DE_PEER,443),timeout=4):pass
    out('RU_PRIVATE_TCP_443','PASS')

def critical():
    _,s=run('systemctl','list-units','--type=service','--state=active','--no-pager','--plain','--no-legend')
    return {line.split()[0] for line in s.splitlines() if line.split() and re.fullmatch(r'(?:nginx|telemt[^ ]*|xray[^ ]*|mnebyvpn[^ ]*|mnebydns[^ ]*|mneby-awg[^ ]*|awg[^ ]*)\.service',line.split()[0]) and line.split()[0] not in (OLD,NEW)}

def down_legacy_orphan():
    if linkkind()=='wireguard':
        _,hs=run('wg','show',LINK,'latest-handshakes');require(len(hs.splitlines())==1,'orphan_peer_count_changed')
        run('/usr/bin/wg-quick','down',LINK,timeout=35)
        out('RU_LEGACY_ORPHAN_REMOVED',True)
    require(linkkind()=='absent','legacy_interface_not_removed')

def rollback():
    # Restoration of the original service ownership and enablement only.
    errors=[]
    for cmd in [('systemctl','stop',NEW),('systemctl','disable',NEW)]:
        try:run(*cmd,timeout=35)
        except Guard as e:errors.append(str(e))
    try:
        down_legacy_orphan()
        for cmd in [('systemctl','unmask',OLD),('systemctl','enable',OLD),('systemctl','reset-failed',OLD),('systemctl','start',OLD)]:run(*cmd,timeout=35)
    except Guard as e:errors.append(str(e))
    good=not errors and active(OLD)=='active' and enabled(OLD)=='enabled' and enabled(NEW)=='disabled' and linkkind()=='wireguard'
    out('RU_ROLLBACK',{'restored':good,'errors':errors});return good

def interrupted(signum,frame):raise Guard('interrupted')
def repair():
    require(socket.gethostname().strip()!='First030526','refuse_DE_host')
    _,addresses=run('ip','-4','-j','address','show');
    require(any(a.get('local')==RU_PUBLIC for i in json.loads(addresses) for a in i.get('addr_info',[])),'not_RU188')
    with open('/run/lock/mneby-tg-relay-cutover.lock','w') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        mode,states=preflight();public_before=route(DE_PUBLIC);services_before=critical()
        if mode=='already_healthy':verify(public_before);out('RU_RESULT','ALREADY_HEALTHY');return
        transition(public_before,services_before)

def transition(public_before,services_before):
    # First exclude competing starts, then switch the one broken tunnel.
    try:
        run('systemctl','disable',OLD)
        # Stop while the loaded service still has its ExecStop; mask immediately afterwards.
        if active(OLD)=='active':run('systemctl','stop',OLD,timeout=35)
        run('systemctl','mask',OLD);run('systemctl','reset-failed',OLD,check=False)
        # Failed prior start may leave the exact reviewed kernel WG interface orphaned.
        down_legacy_orphan()
        run('systemctl','reset-failed',NEW,check=False);run('systemctl','enable',NEW);run('systemctl','start',NEW,timeout=40)
        verify(public_before)
        # Controlled restart proves the conflicting unit cannot reclaim the link.
        run('systemctl','restart',NEW,timeout=45);verify(public_before)
        missing=sorted(services_before-critical());out('RU_UNRELATED_ACTIVE_SERVICES_LOST',missing);require(not missing,'unrelated_service_stopped')
    except (Guard,OSError,ValueError,subprocess.SubprocessError) as e:
        out('RU_REPAIR_ERROR',str(e) if isinstance(e,Guard) else type(e).__name__)
        if not rollback():raise Guard('rollback_incomplete') from None
        raise Guard('rolled_back') from None
    out('RU_RESULT','REPAIRED_AND_RESTART_VERIFIED')

def de_check(after=False):
    require(socket.gethostname().strip()=='First030526','not_DE89');require(active(NEW)=='active' and enabled(NEW)=='enabled','DE_AWG_not_ready');require(active(OLD)=='inactive' and enabled(OLD)=='disabled','DE_legacy_not_disabled');require(linkkind()=='tun','DE_not_tun');out('DE_READY',True)
    if after:require(ping(RU_PEER)>=4,'DE_reverse_ping_failed');out('DE_RESULT','VERIFIED')

def selftest():
    assert hook_safe('iptables -t nat -D POSTROUTING -o %i -m mark --mark 0x77 -j MASQUERADE || true; ip route flush table 51820 || true')
    assert not hook_safe('ip route flush table main') and not hook_safe('iptables -F') and not hook_safe('curl https://example.com')
    from unittest.mock import patch
    expected=[('systemctl','disable',OLD),('systemctl','stop',OLD),('systemctl','mask',OLD),('systemctl','reset-failed',OLD),('systemctl','reset-failed',NEW),('systemctl','enable',NEW),('systemctl','start',NEW),('systemctl','restart',NEW)]
    import __main__ as me
    with patch.object(me,'out'),patch.object(me,'run') as r,patch.object(me,'active',return_value='active'),patch.object(me,'down_legacy_orphan'),patch.object(me,'verify') as v,patch.object(me,'critical',return_value={'nginx.service'}),patch.object(me,'rollback') as rb:
        transition({'dev':'ens3'},{'nginx.service'});assert [c.args for c in r.call_args_list]==expected and v.call_count==2 and not rb.called
    with patch.object(me,'out'),patch.object(me,'run'),patch.object(me,'active',return_value='failed'),patch.object(me,'down_legacy_orphan'),patch.object(me,'verify',side_effect=Guard('peer_ping_failed')),patch.object(me,'rollback',return_value=True) as rb:
        try:transition({},set());raise AssertionError('missing failure')
        except Guard as e:assert str(e)=='rolled_back' and rb.call_count==1
    with patch.object(me,'out'),patch.object(me,'linkkind',side_effect=['wireguard','absent']),patch.object(me,'run',return_value=(0,'peer 0')) as r:
        down_legacy_orphan();assert r.call_args_list[-1].args==('/usr/bin/wg-quick','down',LINK)
    with patch.object(me,'linkkind',return_value='tun'),patch.object(me,'run') as r:
        try:down_legacy_orphan();raise AssertionError('unsafe tun removal')
        except Guard as e:assert str(e)=='legacy_interface_not_removed' and not r.called
    print('OFFLINE_SELFTEST=PASS')
if __name__=='__main__':
    try:
        mode=sys.argv[1]
        if mode=='TEST':selftest()
        elif mode=='DE_PRE':de_check()
        elif mode=='DE_POST':de_check(True)
        elif mode=='RU_APPLY':
            for sig in (signal.SIGHUP,signal.SIGTERM,signal.SIGINT):signal.signal(sig,interrupted)
            repair()
        else:raise Guard('unknown_mode')
    except (Guard,OSError,ValueError,KeyError,IndexError) as e:
        out('FAILED',str(e) if isinstance(e,Guard) else type(e).__name__);sys.exit(1)

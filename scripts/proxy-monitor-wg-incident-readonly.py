import datetime as dt
import json, pathlib, re, subprocess, sys, time
ROLE = sys.argv[1]
assert ROLE in ('RU','DE','TEST')
PEER = '10.66.77.1' if ROLE == 'RU' else '10.66.77.2'
SINCE='2026-11-25 00:00:00 UTC'; INCIDENT_START='2026-12-25 03:00:00 UTC'; INCIDENT_END='2026-12-25 03:30:00 UTC'
def call(*args,timeout=12):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
        return p.returncode,p.stdout
    except (OSError,subprocess.TimeoutExpired):return 255,''
def emit(key,value):
    print(ROLE+'_'+key+'='+json.dumps(value,ensure_ascii=True,separators=(',',':'),sort_keys=True),flush=True)
def timestamp(v):
    try:return dt.datetime.fromtimestamp(int(v)/1000000,dt.timezone.utc).isoformat()
    except (ValueError,TypeError,OSError):return None
PATTERNS={
 'WG_STARTING':r'starting.*(?:amneziawg|wireguard)|starting.*wg-quick', 'WG_STARTED':r'finished.*(?:amneziawg|wireguard)|started.*(?:amneziawg|wireguard)',
 'WG_STOPPING':r'stopping.*(?:amneziawg|wireguard)|stopping.*wg-quick', 'WG_STOPPED':r'stopped.*wireguard|stopped.*amneziawg',
 'WG_FAILED':r'failed with result|failed to start|main process exited|control process exited',
 'ALREADY_EXISTS':r'file exists|already exists', 'NO_DEVICE':r'cannot find device|no such device|not a wireguard interface',
 'PERMISSION':r'operation not permitted|permission denied', 'INVALID_CONFIG':r'invalid argument|configuration parsing error|line unrecognized',
 'CONNTRACK_FULL':r'nf_conntrack.*table full', 'OOM':r'out of memory|oom-kill|killed process',
 'NET_LINK_DOWN':r'link (is |becomes )?down|lost carrier|carrier lost', 'NET_LINK_UP':r'link (is |becomes )?up|gained carrier',
 'CLOCK_STEP':r'clock.*(changed|jumped|stepped)|time.*(jumped|stepped)|system clock time unset',
 'CLOCK_SYNC_LOST':r'no suitable server|timed out waiting for reply|no server suitable|not synchronized',
 'WG_HANDSHAKE_ERROR':r'handshake.*(did not complete|failed|timeout|timed out)',
 'WG_PEER_FAIL':r'wg_peer\s*[:=]\s*FAIL', 'WG_PEER_OK':r'wg_peer\s*[:=]\s*OK',
 'CRON_MONITOR':r'proxy-monitor', 'CLOCK_CORRECTED':r'"corrected"\s*:\s*true',
 'CLOCK_GUARD_FAIL':r'validated_offset|at least two timely|clock offset exceeds|time sources disagree',
}

def classify(msg):return [k for k,p in PATTERNS.items() if re.search(p,msg,re.I)]
def journal(label,selectors,since,end=None,limit=2500):
    args=['journalctl','--no-pager','-o','json','--since',since,'-n',str(limit),*selectors]
    if end:args+=['--until',end]
    rc,out=call(*args,timeout=20); rows=[]; total=0
    for line in out.splitlines():
        try:j=json.loads(line);msg=j.get('MESSAGE','');msg=msg if isinstance(msg,str) else '';total+=1
        except (ValueError,TypeError):continue
        tags=classify(msg)
        if tags:rows.append({'utc':timestamp(j.get('__REALTIME_TIMESTAMP')),'tags':tags})
    emit(label,{'rc':rc,'rows':total,'possibly_truncated':total>=limit,'classified':len(rows),'events':rows[-80:]})

if ROLE=='TEST':
    assert classify('wg_peer: FAIL')==['WG_PEER_FAIL']
    assert 'ALREADY_EXISTS' in classify('RTNETLINK answers: File exists')
    assert 'CONNTRACK_FULL' in classify('nf_conntrack: table full, dropping packet')
    assert timestamp('0')=='1970-01-01T00:00:00+00:00'
    print('OFFLINE_SELFTEST=PASS')
    sys.exit(0)
emit('UTC',dt.datetime.now(dt.timezone.utc).isoformat())
try:
    btime=int(re.search(r'^btime (\d+)$',pathlib.Path('/proc/stat').read_text(),re.M)[1]);emit('BOOT_UTC',dt.datetime.fromtimestamp(btime,dt.timezone.utc).isoformat())
except (OSError,ValueError,TypeError):emit('BOOT_UTC',None)
rc,out=call('systemctl','show','wg-quick@tg-relay.service','-p','ActiveState,SubState,Result,ExecMainStatus,ActiveEnterTimestamp,InactiveEnterTimestamp,StateChangeTimestamp,NRestarts')
props={};allowed={'ActiveState','SubState','Result','ExecMainStatus','ActiveEnterTimestamp','InactiveEnterTimestamp','StateChangeTimestamp','NRestarts'}
for line in out.splitlines():
    k,sep,v=line.partition('=')
    if k in allowed and sep:props[k]=v[:100]
emit('WG_UNIT',{'rc':rc,**props})
for unit in ('wg-quick@tg-relay.service','mneby-awg-tg-relay.service','awg-quick@tg-relay.service'):
    rc,out=call('systemctl','is-enabled',unit); st=out.strip();emit('ENABLED_'+unit,st if st in ('enabled','disabled','masked','static','indirect','generated','not-found','enabled-runtime','masked-runtime','alias') else 'unknown')
    rc,out=call('systemctl','show',unit,'-p','LoadState,ActiveState,SubState,Result,ExecMainStatus,ActiveEnterTimestamp,InactiveEnterTimestamp,StateChangeTimestamp,NRestarts')
    props={};
    for line in out.splitlines():
        k,sep,v=line.partition('=')
        if k in allowed|{'LoadState'} and sep:props[k]=v[:100]
    emit('UNIT_'+unit,{'rc':rc,**props})
rc,out=call('awg','show','tg-relay','latest-handshakes'); ts=[int(x.split()[-1]) for x in out.splitlines() if len(x.split())==2 and x.split()[-1].isdigit()]
emit('AWG_HANDSHAKE',{'rc':rc,'peer_count':len(ts),'ages_s':[round(time.time()-t) if t else None for t in ts]})
rc,out=call('wg','show','tg-relay','latest-handshakes'); ts=[int(x.split()[-1]) for x in out.splitlines() if len(x.split())==2 and x.split()[-1].isdigit()]
emit('HANDSHAKE',{'rc':rc,'peer_count':len(ts),'ages_s':[round(time.time()-t) if t else None for t in ts]})
rc,out=call('wg','show','tg-relay','persistent-keepalive');emit('KEEPALIVE',{'rc':rc,'seconds':[v.split()[-1] for v in out.splitlines() if re.fullmatch(r'(?:off|\d+)',v.split()[-1])]})
rc,out=call('ip','-d','-j','link','show','tg-relay')
try:link=json.loads(out)[0];emit('WG_LINK',{'mtu':link['mtu'],'kind':str(link.get('linkinfo',{}).get('info_kind','unknown'))[:40],'operstate':link['operstate'],'flags':[f for f in link['flags'] if f in ('UP','LOWER_UP','POINTOPOINT','NOARP')]})
except (ValueError,KeyError,IndexError):emit('WG_LINK',{'rc':rc,'present':False})
rc,out=call('ip','-j','route','get',PEER)
try:emit('PEER_ROUTE',{'rc':rc,'device':json.loads(out)[0].get('dev','?')})
except (ValueError,IndexError):emit('PEER_ROUTE',{'rc':rc})
rc,out=call('ping','-n','-q','-c','5','-i','0.3','-W','2',PEER,timeout=10)
m=re.search(r'(\d+) packets transmitted, (\d+) received, ([0-9.]+)% packet loss',out);emit('PEER_ICMP',{'rc':rc,'sent':int(m[1]) if m else None,'received':int(m[2]) if m else None,'loss_pct':float(m[3]) if m else None})
for name in ('nf_conntrack_count','nf_conntrack_max'):
    try:emit(name,int(pathlib.Path('/proc/sys/net/netfilter',name).read_text()))
    except (OSError,ValueError):emit(name,None)
rc,out=call('timedatectl','show','-p','NTPSynchronized','-p','NTP');emit('TIME_SYNC',{'rc':rc,'ntp':bool(re.search(r'^NTP=yes$',out,re.M)),'synced':bool(re.search(r'^NTPSynchronized=yes$',out,re.M))})
journal('WG_MONTH',['-u','wg-quick@tg-relay.service'],SINCE,limit=1000)
journal('AWG_MONTH',['-u','mneby-awg-tg-relay.service','-u','awg-quick@tg-relay.service'],SINCE,limit=1000)
journal('AWG_INCIDENT',['-u','mneby-awg-tg-relay.service','-u','awg-quick@tg-relay.service'],INCIDENT_START,INCIDENT_END,limit=1000)
journal('CLOCK_INCIDENT',['-u','relay89-clock-guard.service','-u','systemd-timesyncd.service','-u','chrony.service'],INCIDENT_START,INCIDENT_END,limit=1000)
journal('KERNEL_INCIDENT',['-k'],INCIDENT_START,INCIDENT_END,limit=1000)
journal('MONITOR_INCIDENT',['-t','CRON','-t','proxy-monitor'],INCIDENT_START,INCIDENT_END,limit=1000)
journal('MONITOR_MONTH',['-t','proxy-monitor'],SINCE,limit=2500)
# Only report static features of the actual monitor, never raw config or credentials.
cron=pathlib.Path('/etc/cron.d/proxy-monitor'); paths=[]
try:
    raw=cron.read_text(errors='replace')[:30000]
    paths=[pathlib.Path(x) for x in re.findall(r'(/(?:usr/local/(?:s?bin)|opt|root)/[A-Za-z0-9_./-]*proxy[-_]?monitor[A-Za-z0-9_.\-/]*)',raw)]
except OSError: raw=''
paths += [pathlib.Path('/usr/local/sbin/proxy-monitor.sh'),pathlib.Path('/usr/local/bin/proxy-monitor.sh'),pathlib.Path('/usr/local/sbin/proxy-monitor'),pathlib.Path('/usr/local/bin/proxy-monitor')]
for p in dict.fromkeys(paths):
    try:
        if not p.is_file() or p.stat().st_size>100000:continue
        data=p.read_text(errors='replace'); lines=data.splitlines(); hits=[i for i,l in enumerate(lines) if 'wg_peer' in l.lower()]; context='\n'.join(lines[j] for i in hits for j in range(max(0,i-5),min(i+6,len(lines))))
        flags={'mentions_wg_peer':bool(hits),'uses_ping_near_peer':bool(re.search(r'\bping\b',context)),'uses_handshake_near_peer':bool(re.search(r'latest.handshake|handshake',context,re.I)),'uses_tcp_near_peer':bool(re.search(r'\b(curl|nc|tcp)\b',context)),'mentions_tg_relay': 'tg-relay' in context,'mentions_peer_10_66_77_2':'10.66.77.2' in context,'mentions_peer_10_66_77_1':'10.66.77.1' in context,'ping_count_flags':re.findall(r'\bping\b[^\n;]{0,100}?\s-c\s*(\d+)',context),'ping_timeout_flags':re.findall(r'\bping\b[^\n;]{0,100}?\s-W\s*(\d+)',context),'near_peer_lines':len(set(hits))}
        emit('MONITOR_STATIC',flags)
    except OSError:continue
emit('MONITOR_CRON_PRESENT',cron.exists())
for p in (pathlib.Path(x) for x in ('/var/lib/proxy-monitor/state','/var/lib/proxy-monitor/state.json','/var/lib/proxy-monitor.state','/var/tmp/proxy-monitor.state','/run/proxy-monitor.state','/tmp/proxy-monitor.state')):
    try:
        if p.is_file() and p.stat().st_size<20000:
            raw=p.read_text(errors='replace'); vals=re.findall(r'(?i)wg_peer[\"\']?\s*[:=]\s*[\"\']?(OK|FAIL)\b',raw)
            emit('MONITOR_STATE',{'wg_peer':vals[-1].upper() if vals else 'unknown','mtime_utc':dt.datetime.fromtimestamp(p.stat().st_mtime,dt.timezone.utc).isoformat()})
    except OSError:pass
emit('COMPLETE',True)

"""Fixed scope production observations and cleanup of the expired 06:18 UTC canary."""
import datetime
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import uuid

role=sys.argv[1]
now=datetime.datetime.now(datetime.timezone.utc)
fi=role=="fi"
print('node UTC',now.isoformat(),flush=True)
sync=subprocess.run(['timedatectl','show','-p','NTPSynchronized','--value'],capture_output=True,text=True).stdout.strip()
print('native NTP synchronized',sync,flush=True)
state=Path('/var/lib/mnebyvpn-nodekit/fi-test-01/dns-auth' if fi else '/var/lib/mnebyvpn-fi-dns-controller')
units=('dns-country.service','sni-routed-v3.service','public-dot.socket','public-https.socket','clock.service') if fi else ('dns-publisher.service','dns-meter.service','dns-reverse.service')
for suffix in units:
    unit='mnebyvpn-fi-'+suffix
    print(unit,subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True).stdout.strip(),flush=True)
path=state/'snapshot.json'
if path.is_file():
    snapshot=json.loads(path.read_bytes())
    until=datetime.datetime.fromisoformat(snapshot['validUntil'].replace('Z','+00:00'))
    print('snapshot revision',snapshot['revision'],'current grants',len(snapshot['grants']),'valid seconds left',int((until-now).total_seconds()),flush=True)
if fi:
    marker=state/'customer-dataplane.enable'
    print('production marker valid',marker.is_file() and marker.read_bytes()==b'fi-dns-customer-v1\n',flush=True)
    cmd=subprocess.check_output(['systemctl','show','--value','-p','ExecStart','mnebyvpn-fi-dns-country.service'],text=True)
    print('customer runtime', '/opt/mnebyvpn-fi-dns-customers-v1/' in cmd,flush=True)
    for port in (18854,8853,14443):
        with socket.socket() as s:
            s.settimeout(2)
            print('loopback',port,s.connect_ex(('127.0.0.1',port))==0,flush=True)
    lines=subprocess.run(['journalctl','-u','mnebyvpn-fi-dns-country','--since','-45min','-n','400','--no-pager','-o','cat'],capture_output=True,text=True).stdout.splitlines()
    print('snapshot refresh errors',lines.count('FI_PRIVATE_SNAPSHOT_REFRESH_FAILED'),flush=True)
    import asyncio
    import time
    import os
    runtime=Path('/opt/mnebyvpn-fi-dns-customers-v1')
    sys.path.insert(0,str(runtime))
    import fi_routed_runtime as rt
    import fi_dns_signed_grants as grants
    import fi_dns_customer_policy as policy
    async def check():
        transport=rt.ReverseTransport()
        step='reverse_ping'
        try:
            print('reverse ping', await transport.exchange(rt.PING_OP,timeout=6)==rt.PONG,flush=True)
            step='reverse_snapshot'
            raw=await transport.snapshot()
            data=json.loads(raw)
            print('received revision',data['revision'],'grants',len(data['grants']),'age_s',int(time.time()-grants.utc_seconds(data['issuedAt'])),flush=True)
            step='schema_and_time'
            grants.validate(data,time.time())
            step='signature'
            grants.verify_signature(data,rt.CONTROLLER,rt.CONTROLLER_PIN)
            print('verified signed message; marker readable',policy.customer_enabled(),'receiver local revision',json.loads(rt.RECEIVE_HIGHWATER.read_bytes())['revision'],flush=True)
            print('sender issue',data['issuedAt'],'local now',datetime.datetime.now(datetime.timezone.utc).isoformat(),flush=True)
            print('snapshot mode',oct(path.stat().st_mode & 0o777),'nlink',path.stat().st_nlink,flush=True)
        except Exception as exc:
            print('failing step',step,type(exc).__name__,'errno',getattr(exc,'errno',None),flush=True)
    asyncio.run(check())
    import hashlib
    clock=Path('/opt/mnebyvpn-fi-dns-node/fi_dns_reverse_clock.py')
    if hashlib.sha256(clock.read_bytes()).hexdigest()!='c1a1486c5b530f4282fae413b3838be140a9bd6200073a6a77e8d73219984e8b':
        raise RuntimeError('unexpected_clock_utility')
    lines=subprocess.run(['journalctl','-u','mnebyvpn-fi-clock.service','-n','25','--no-pager','-o','cat'],capture_output=True,text=True).stdout.splitlines()
    print('recent clock events',[x for x in lines if x.startswith('FI_CLOCK_')],flush=True)
    proc=subprocess.run([sys.executable,str(clock),'--repair'],capture_output=True,text=True,timeout=40)
    print('bounded clock check result',proc.returncode,[x for x in (proc.stdout+proc.stderr).splitlines() if x.startswith('FI_CLOCK_')],flush=True)
    print('clock timer active',subprocess.run(['systemctl','is-active','mnebyvpn-fi-clock.timer'],capture_output=True,text=True).stdout.strip(),flush=True)
    if proc.returncode==0:
        time.sleep(2)
        asyncio.run(check())
        data=json.loads(path.read_bytes())
        print('installed FI revision',data['revision'],'submitted at',data['issuedAt'],flush=True)
    print('systemd service pid',subprocess.check_output(['systemctl','show','--value','-p','MainPID','mnebyvpn-fi-dns-country.service'],text=True).strip(),flush=True)
    print('available MiB',os.statvfs(state).f_bavail*os.statvfs(state).f_frsize//1048576,'free inodes',os.statvfs(state).f_favail,flush=True)
    sys.exit(0)

def sql(query):
    command=['docker','exec','-i','mnebyvpn-stage-postgres','psql','-XqAt','-v','ON_ERROR_STOP=1','-U','mnebyvpn_stage','-d','mnebyvpn_stage']
    res=subprocess.run(command,input='\\set VERBOSITY verbose\n'+query,text=True,capture_output=True,timeout=20)
    if res.returncode:
        safe=re.findall(r'(?:ERROR:\s+([A-Z0-9]{5}):|(?:CONSTRAINT NAME|TABLE NAME):\s+([a-z0-9_]+)|(?:constraint|relation) "([a-z0-9_]+)")',res.stderr)
        print('SQL diagnostic',safe,flush=True)
        raise RuntimeError('test_fixture_cleanup')
    return res.stdout.strip()
rows=sql("""SELECT a.id,o.id,e.id FROM accounts a JOIN orders o ON o.account_id=a.id
 JOIN entitlements e ON e.source_order_id=o.id AND e.account_id=a.id
 WHERE a.telegram_user_id IS NULL AND o.product='smart_dns' AND o.state='PAID'
 AND o.provider='fi_dns_release_canary' AND o.amount_minor=0 AND e.dns_query_quota_per_30d=4
 AND o.created_at BETWEEN timestamptz '2026-12-02 06:17:00Z' AND timestamptz '2026-12-02 06:19:00Z';""").splitlines()
print('matched isolated test rows',len(rows),flush=True)
if len(rows)==1:
    a,o,e=[str(uuid.UUID(item)) for item in rows[0].split('|')]
    tables=[('fi_dns_meter_requests','entitlement_id',e),('personal_dns_query_reservations','entitlement_id',e),
            ('personal_dns_query_windows','entitlement_id',e),('fi_dns_regional_credentials','entitlement_id',e),
            ('personal_dns_credentials','entitlement_id',e),('reconcile_outbox','entitlement_id',e),
            ('provisioning_state','entitlement_id',e),('entitlements','id',e),('orders','id',o),('accounts','id',a)]
    # Each deletion belongs exclusively to the identified, zero-cost synthetic order.
    sql('BEGIN;\n'+'\n'.join(f"DELETE FROM {table} WHERE {key}='{val}';" for table,key,val in tables)+'\nCOMMIT;')
    print('fixture removed',sql(f"SELECT NOT EXISTS(SELECT 1 FROM accounts WHERE id='{a}');"),flush=True)
elif rows:
    raise ValueError('ambiguous_fixture')

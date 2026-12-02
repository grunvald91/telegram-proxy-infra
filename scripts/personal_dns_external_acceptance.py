"""Exercise the two public customer DoT endpoints with one ten-minute test subscription."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import secrets
import socket
import ssl
import sys
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'nodekit'))
import fi_external_customer_e2e as customer
from mnebydns_destination_egress import observed_exit


def traces(route):
    host = 'claude.ai'
    ingress, expected = route
    ok = 0
    for i in range(6):
        try:
            address, country = observed_exit(host, ingress)
            if expected:
                customer.require((str(address),country)==expected, 'wrong_exit')
            print('claude.ai', ingress, 'sample', i+1, 'TLS+HTTP OK', country, flush=True)
            ok += 1
        except Exception as exc:
            print('claude.ai', ingress, 'sample', i+1, type(exc).__name__, flush=True)
        time.sleep(1)
    return ok


def profiles():
    a,o,e = (str(uuid.uuid4()) for _ in range(3))
    de,fi = secrets.token_hex(6),secrets.token_hex(6)
    digest = hashlib.sha256(de.encode()).hexdigest()
    customer.require(customer.sql("SELECT 1;")=="1","unreachable_controller")
    try:
        result = customer.sql(f"""BEGIN;
          INSERT INTO accounts(id) VALUES('{a}');
          INSERT INTO orders(id,account_id,product,provider,amount_minor,currency,state)
            VALUES('{o}','{a}','smart_dns','{customer.PROVIDER}',0,'RUB','PAID');
          INSERT INTO entitlements(id,account_id,source_order_id,product,state,revision,starts_at,expires_at,dns_query_quota_per_30d)
            VALUES('{e}','{a}','{o}','smart_dns','ACTIVE',1,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',4);
          SELECT issue_personal_dns_credential('{e}','{de}','{digest}',4);
          SELECT issue_regional_dns_credential('{a}','{e}','FI','{fi}',0);
          COMMIT;""")
        print('issuance DE and FI:',result.splitlines() if all(s in ('ISSUED','DENY_DISABLED','DENY_INACTIVE') for s in result.splitlines()) else 'unexpected_status',flush=True)
        customer.require(result.splitlines()==['ISSUED','ISSUED'],'regional_issuance')
        routes=[('DE',de+'.dns.mnebyvpn.site',customer.RU,'89.125.90.101'),('FI',fi+'.fi.mnebyvpn.site',customer.FI,customer.FI)]
        for country,host,entry,exit_ip in routes:
            customer.await_positive(host,'example.org')
            for domain in ('gemini.google.com','chatgpt.com'):
                answers=customer.a_addresses(customer.positive(host,domain),domain)
                customer.require(answers=={entry},country+'_unexpected_mapping_'+domain)
                if domain=='chatgpt.com':
                    address,region=observed_exit(domain,entry)
                    customer.require((str(address),region)==(exit_ip,country),country+'_unexpected_exit')
                    print(country, domain,'destination reports',address,region,flush=True)
                else:
                    with socket.create_connection((entry,443),timeout=7) as raw:
                        with ssl.create_default_context().wrap_socket(raw,server_hostname=domain) as tls:
                            print(country,domain,'personal A =',entry,'TLS =',tls.version(),flush=True)
        for country,host,_,_ in routes:
            rc,an,_ = customer.dot(host,'gemini.google.com')
            customer.require(rc!=0 and an==0,country+'_premium_after_limit')
            customer.require(customer.positive(host,'example.org'),country+'_ordinary_after_limit')
            print(country,'after shared quota exhaustion: Gemini rcode',rc,'answers',an,'ordinary domain OK',flush=True)
    finally:
        customer.sql(f"""BEGIN;
          DELETE FROM fi_dns_meter_requests WHERE entitlement_id='{e}';
          DELETE FROM personal_dns_query_reservations WHERE entitlement_id='{e}';
          DELETE FROM personal_dns_query_windows WHERE entitlement_id='{e}';
          DELETE FROM fi_dns_regional_credentials WHERE entitlement_id='{e}';
          DELETE FROM personal_dns_credentials WHERE entitlement_id='{e}';
          DELETE FROM entitlements WHERE id='{e}' AND account_id='{a}' AND source_order_id='{o}';
          DELETE FROM orders WHERE id='{o}' AND account_id='{a}' AND provider='{customer.PROVIDER}' AND amount_minor=0;
          DELETE FROM accounts WHERE id='{a}' AND telegram_user_id IS NULL;
          COMMIT;""")
        print('synthetic subscription removed',flush=True)


if __name__=='__main__':
    for tag, addr in [('DE ingress',customer.RU),('DE exit','89.125.90.101'),('FI',customer.FI)]:
        for port in (22,443,853):
            try:
                with socket.create_connection((addr,port),timeout=4):
                    print(tag,'TCP',port,'connected',flush=True)
            except OSError as exc:
                print(tag,'TCP',port,type(exc).__name__,flush=True)
    with ThreadPoolExecutor(max_workers=3) as pool:
        result=pool.map(traces,[(customer.FI,(customer.FI,'FI')),(customer.RU,('89.125.90.101','DE')),('claude.ai',None)])
        counts=list(result)
    print('Claude successful TLS/HTTP samples out of 6: FI, DE, direct',counts,flush=True)
    profiles()
    customer.require(all(x==6 for x in counts),'intermittent_HTTPS')

#!/usr/bin/env python3
"""Verify two public Belarus routes on one disposable paid-equivalent grant."""
import hashlib
import secrets
import sys
import uuid

import fi_external_customer_e2e as e

PROVIDER='by_dns_release_canary'
DE='89.125.90.101'


def main():
    a,o,ent=[str(uuid.uuid4()) for _ in range(3)]
    de,fi=secrets.token_hex(6),secrets.token_hex(6)
    digest=hashlib.sha256(de.encode()).hexdigest()
    de_host='by-'+de+'.by.mnebyvpn.site'
    fi_host='by-'+fi+'.fi.mnebyvpn.site'
    e.require(e.sql("SELECT enabled::text FROM public.fi_dns_meter_gate WHERE singleton;")=='true',
              'EXISTING_FI_GATE_CLOSED')
    try:
        # No payment event, Telegram identity, invoice, or money movement.
        # Expiry bounds access even if the runner loses connectivity.
        e.require(e.sql(f"""BEGIN;
          INSERT INTO accounts(id) VALUES('{a}');
          INSERT INTO orders(id,account_id,product,provider,amount_minor,currency,state)
            VALUES('{o}','{a}','smart_dns','{PROVIDER}',0,'RUB','PAID');
          INSERT INTO entitlements(id,account_id,source_order_id,product,state,revision,starts_at,expires_at,dns_query_quota_per_30d)
            VALUES('{ent}','{a}','{o}','smart_dns','ACTIVE',1,
              clock_timestamp()-interval '1 minute',clock_timestamp()+interval '8 minutes',2);
          DO $fixture$ BEGIN
            IF issue_personal_dns_credential('{ent}','{de}','{digest}',2)<>'ISSUED'
            THEN RAISE EXCEPTION 'DE fixture'; END IF;
            IF public.issue_regional_dns_credential('{a}','{ent}','FI','{fi}',0)<>'ISSUED'
            THEN RAISE EXCEPTION 'FI fixture'; END IF;
          END $fixture$;
          COMMIT; SELECT 'READY';""")=='READY','FIXTURE_NOT_CREATED')

        def quota():
            return e.sql(f"""SELECT COALESCE((SELECT used_queries::text||'|'||reserved_queries::text
              FROM personal_dns_query_windows WHERE entitlement_id='{ent}' AND period_index=0),'0|0');""")

        e.positive(de_host,'example.com')
        e.await_positive(fi_host,'example.com',seconds=70)
        e.require(quota()=='0|0','ORDINARY_QUERIES_CHARGED')
        for host,expected in ((de_host,DE),(fi_host,e.FI)):
            answer=e.positive(host,'www.youtube.com')
            e.require(e.a_addresses(answer,'www.youtube.com')=={expected},'WRONG_YOUTUBE_EGRESS')
        e.require(quota()=='2|0','SHARED_QUOTA_NOT_CHARGED')
        for host in (de_host,fi_host):
            e.require(e.denied(host,'www.youtube.com'),'SHARED_QUOTA_EXCEEDED')
        print('BY_DNS_EXTERNAL=DE_AND_FI_PAID;YOUTUBE_COUNTRY_ADDRESSES=PASS;ONE_QUOTA=2/2',flush=True)

        e.require(e.sql(f"""UPDATE entitlements SET expires_at=clock_timestamp()
          WHERE id='{ent}' AND account_id='{a}' AND source_order_id='{o}';
          SELECT 'EXPIRED';""")=='EXPIRED','FIXTURE_EXPIRY_FAILED')
        e.require(e.denied(de_host,'example.com'),'DE_REVOCATION_FAILED')
        e.await_denied(fi_host,'example.com',seconds=100)
        print('BY_DNS_EXTERNAL=DE_AND_FI_REVOCATION_PASS',flush=True)
    finally:
        e.require(e.sql(f"""BEGIN;
          DELETE FROM fi_dns_meter_requests WHERE entitlement_id='{ent}';
          DELETE FROM personal_dns_query_reservations WHERE entitlement_id='{ent}';
          DELETE FROM personal_dns_query_windows WHERE entitlement_id='{ent}';
          DELETE FROM fi_dns_regional_credentials WHERE entitlement_id='{ent}';
          DELETE FROM personal_dns_credentials WHERE entitlement_id='{ent}';
          DELETE FROM entitlements WHERE id='{ent}' AND account_id='{a}' AND source_order_id='{o}';
          DELETE FROM orders WHERE id='{o}' AND account_id='{a}' AND provider='{PROVIDER}' AND amount_minor=0;
          DELETE FROM accounts WHERE id='{a}' AND telegram_user_id IS NULL;
          COMMIT; SELECT (NOT EXISTS(SELECT 1 FROM accounts WHERE id='{a}'))::text;""")=='true',
          'FIXTURE_CLEANUP_UNVERIFIED')
    unknown=secrets.token_hex(6)
    for suffix in ('.by.mnebyvpn.site','.fi.mnebyvpn.site'):
        e.require(e.denied('by-'+unknown+suffix,'example.com'),'UNKNOWN_BEARER_ACCEPTED')
    print('BY_DNS_EXTERNAL=UNKNOWN_DENIED;FIXTURE_REMOVED',flush=True)


if __name__=='__main__':
    try: main()
    except Exception as error:
        print('BY_DNS_EXTERNAL_BLOCKED='+(str(error) if isinstance(error,e.Blocked) else type(error).__name__),
              file=sys.stderr)
        sys.exit(2)

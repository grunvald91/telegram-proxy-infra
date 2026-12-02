-- Production contract: synthetic rows only, never committed.
-- Run on the canonical DB as its existing deployment role; exercise the
-- actual website role for all customer-facing calls. Do not touch the gate.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout='3s';
SET LOCAL statement_timeout='10s';
SET LOCAL idle_in_transaction_session_timeout='45s';
DO $contract$
DECLARE
 a uuid; b uuid:=gen_random_uuid(); o uuid; e uuid;
 sa text; sb text:=encode(sha256(convert_to(b::text,'UTF8')),'hex');
 de text; fi text; fi2 text; de_hash text;
 t timestamptz; is_trial boolean;
 actor bigint:=1000000000000+floor(random()*100000000)::bigint;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM fi_dns_meter_gate WHERE singleton AND enabled)
 THEN RAISE EXCEPTION 'FI gate closed'; END IF;
 IF NOT EXISTS(SELECT 1 FROM deployment_schema_migrations WHERE file_name='0158_website_regional_dns_access.sql')
 OR NOT EXISTS(SELECT 1 FROM deployment_schema_migrations WHERE file_name='0159_fi_dns_trial_eligibility.sql')
 THEN RAISE EXCEPTION 'FI website migrations absent'; END IF;
 INSERT INTO accounts(id) VALUES(b);
 INSERT INTO website_sessions(token_sha256,account_id,expires_at)
 VALUES(sb,b,clock_timestamp()+interval '10 minutes');
 FOREACH is_trial IN ARRAY ARRAY[false,true] LOOP
  a:=gen_random_uuid(); o:=gen_random_uuid(); e:=gen_random_uuid();
  sa:=encode(sha256(convert_to(a::text,'UTF8')),'hex');
  de:=substr(replace(a::text,'-',''),1,12);
  fi:=substr(replace(o::text,'-',''),1,12);
  fi2:=substr(replace(e::text,'-',''),1,12);
  de_hash:=encode(sha256(convert_to(de,'UTF8')),'hex');
  t:=clock_timestamp()-interval '1 minute';
  IF is_trial THEN
   IF EXISTS(SELECT 1 FROM accounts WHERE telegram_user_id=actor) THEN RAISE EXCEPTION 'fixture collision'; END IF;
   INSERT INTO accounts(id,telegram_user_id) VALUES(a,actor);
  ELSE
   INSERT INTO accounts(id) VALUES(a);
  END IF;
  IF is_trial THEN
   INSERT INTO orders(id,account_id,product,provider,amount_minor,currency,state)
   VALUES(o,a,'smart_dns','internal_trial',0,'XTR','TRIAL');
   INSERT INTO entitlements(id,account_id,source_order_id,product,state,revision,starts_at,expires_at,quota_limit_bytes)
   VALUES(e,a,o,'smart_dns','ACTIVE',1,t,t+interval '24 hours',1073741824);
   INSERT INTO trial_grants(account_id,order_id,product,telegram_user_id,activated_at,access_expires_at)
   VALUES(a,o,'smart_dns',actor,t,t+interval '24 hours');
  ELSE
   INSERT INTO orders(id,account_id,product,provider,amount_minor,currency,state)
   VALUES(o,a,'smart_dns','fi_web_live_canary',20000,'RUB','PAID');
   INSERT INTO entitlements(id,account_id,source_order_id,product,state,revision,starts_at,expires_at,dns_query_quota_per_30d)
   VALUES(e,a,o,'smart_dns','ACTIVE',1,t,t+interval '1 day',1000000);
  END IF;
  INSERT INTO website_sessions(token_sha256,account_id,expires_at)
  VALUES(sa,a,clock_timestamp()+interval '10 minutes');
  EXECUTE 'SET LOCAL ROLE mnebyvpn_site_auth';
  IF website_regional_dns_status(sa,e) IS NOT NULL THEN RAISE EXCEPTION 'FI before DE'; END IF;
  IF website_issue_personal_dns_credential(sa,e,de,de_hash)<>'ISSUED' THEN RAISE EXCEPTION 'DE issue'; END IF;
  IF website_regional_dns_status(sb,e) IS NOT NULL OR website_issue_regional_dns_credential(sb,e,fi,0)<>'DENY_OWNER' THEN RAISE EXCEPTION 'owner isolation'; END IF;
  IF website_regional_dns_status(sa,e)->>'issued' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'FI status'; END IF;
  IF website_issue_regional_dns_credential(sa,e,fi,0)<>'ISSUED' THEN RAISE EXCEPTION 'FI issue'; END IF;
  IF website_regional_dns_status(sa,e)->>'revision' IS DISTINCT FROM '1' THEN RAISE EXCEPTION 'FI revision'; END IF;
  IF website_issue_regional_dns_credential(sa,e,fi2,0)<>'DENY_STALE' THEN RAISE EXCEPTION 'FI stale'; END IF;
  IF website_issue_regional_dns_credential(sa,e,fi2,1)<>'ROTATED' THEN RAISE EXCEPTION 'FI rotate'; END IF;
  EXECUTE 'RESET ROLE';
  IF NOT EXISTS(SELECT 1 FROM personal_dns_credentials WHERE entitlement_id=e AND token_sha256=de_hash) THEN RAISE EXCEPTION 'DE changed'; END IF;
  UPDATE website_sessions SET revoked_at=clock_timestamp() WHERE token_sha256=sa;
  EXECUTE 'SET LOCAL ROLE mnebyvpn_site_auth';
  IF website_regional_dns_status(sa,e) IS NOT NULL OR website_issue_regional_dns_credential(sa,e,fi,2)<>'DENY_OWNER' THEN RAISE EXCEPTION 'revoked session'; END IF;
  EXECUTE 'RESET ROLE';
 END LOOP;
END;
$contract$;
ROLLBACK;
SELECT 'FI_WEB_DB_CONTRACT=PASS';

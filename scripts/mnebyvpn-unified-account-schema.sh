#!/usr/bin/env bash
# Production entry point is called only by the guarded workflow over pinned SSH.
set -Eeuo pipefail
umask 077
stage=$1
[[ "$(id -u)" = 0 && "$stage" =~ ^/run/mnebyvpn-unified\.[A-Za-z0-9]{8}$ && -d "$stage" && ! -L "$stage" ]]
ip -o -4 addr show | grep -Eq '(^| )188\.120\.254\.223/'
for file in 0162_unified_account_membership.sql 0163_unified_account_handoff.sql 0164_unified_account_customer_reads.sql 0165_unified_account_telegram_dns.sql 0166_unified_vpn_notice_recipient.sql; do
  [[ -f "$stage/$file" && ! -L "$stage/$file" && $(stat -c '%u:%a' "$stage/$file") = '0:600' ]]
  # Only the outer transaction markers may be removed; internal PL/pgSQL BEGIN is unchanged.
  [[ $(grep -c '^BEGIN;$' "$stage/$file") = 1 && $(grep -c '^COMMIT;$' "$stage/$file") = 1 ]]
  [[ $(tail -n1 "$stage/$file") = 'COMMIT;' ]]
done
db=mnebyvpn-stage-postgres
pg=(docker exec -i "$db" psql -X -q -A -t -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate -U mnebyvpn_stage -d mnebyvpn_stage)
install -d -m 0700 /root/mnebyvpn-controller/unified-schema-backups
exec 8>/root/mnebyvpn-controller/unified-schema-backups/deploy.lock
flock -w 20 8
backup=$(mktemp /root/mnebyvpn-controller/unified-schema-backups/unified-before.XXXXXXXX.sql)
if ! timeout 45s docker exec "$db" pg_dump --schema-only --no-comments --no-security-labels -U mnebyvpn_stage -d mnebyvpn_stage >"$backup" 2>"$stage/dump.err" || [[ ! -s "$backup" ]]; then
  rm -f -- "$backup"
  echo 'UNIFIED_DB_BACKUP=BLOCKED'
  exit 1
fi
psqlsrc="$stage/apply.sql"
cat >"$psqlsrc" <<'SQL'
\echo BASELINE
BEGIN;
SET LOCAL lock_timeout='8s';
SET LOCAL statement_timeout='35s';
SELECT pg_advisory_xact_lock(30701620304);
CREATE TEMP TABLE unified_approval_objects(signature text PRIMARY KEY);
INSERT INTO unified_approval_objects VALUES
 ('mnebyvpn_account_canonical_id(uuid)'),('mnebyvpn_account_member_ids(uuid)'),
 ('mnebyvpn_account_telegram_id(uuid)'),('mnebyvpn_merge_accounts(uuid,uuid)'),
 ('mnebyvpn_keep_paired_account_identities()'),('mnebyvpn_begin_tg_handoff(bigint,text,text,text)'),
 ('mnebyvpn_confirm_tg_handoff(bigint,text)'),('mnebyvpn_finalize_handoff(text,text,uuid)'),
 ('mnebyvpn_resume_linked_handoff(text,text,uuid)'),('mnebyvpn_purchase_notice_pair(uuid)');
CREATE TEMP TABLE unified_approval_reads(name text PRIMARY KEY);
INSERT INTO unified_approval_reads VALUES
 ('website_personal_dns_status'),('website_issue_personal_dns_credential'),
 ('website_rotate_personal_dns_credential'),('website_regional_dns_status'),
 ('website_issue_regional_dns_credential'),('website_belarus_dns_paid'),
 ('telegram_regional_dns_subscription');
CREATE FUNCTION pg_temp.unified_count() RETURNS integer LANGUAGE sql AS $$
 SELECT ((to_regclass('public.mnebyvpn_account_pairs') IS NOT NULL)::int
       + (to_regclass('public.mnebyvpn_account_handoffs') IS NOT NULL)::int
       + (SELECT count(*) FROM unified_approval_objects
            WHERE to_regprocedure('public.'||signature) IS NOT NULL)
       + (SELECT count(*) FROM pg_trigger WHERE tgrelid='public.accounts'::regclass
            AND tgname='mnebyvpn_keep_paired_account_identities' AND tgenabled='O')
       + (SELECT count(DISTINCT p.proname) FROM unified_approval_reads r JOIN pg_proc p
           ON p.proname=r.name WHERE p.pronamespace='public'::regnamespace
           AND p.prosecdef = (r.name<>'telegram_regional_dns_subscription')
           AND p.prosrc LIKE '%mnebyvpn_account_member_ids%'))::int
$$;
DO $$
BEGIN
 IF current_user<>'mnebyvpn_stage' OR current_database()<>'mnebyvpn_stage'
    OR pg_temp.unified_count() NOT IN (0,20)
    OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='mnebyvpn_site_auth')
 THEN RAISE EXCEPTION 'unexpected schema or role baseline' USING ERRCODE='P1601'; END IF;
END $$;
SELECT pg_temp.unified_count()=0 AS apply_new \gset
\if :apply_new
SQL
for file in 0162_unified_account_membership.sql 0163_unified_account_handoff.sql 0164_unified_account_customer_reads.sql 0165_unified_account_telegram_dns.sql 0166_unified_vpn_notice_recipient.sql; do
  printf '\\echo MIGRATION_%s\n' "${file:0:4}" >>"$psqlsrc"
  sed '/^BEGIN;$/d; /^COMMIT;$/d' "$stage/$file" >>"$psqlsrc"
done
cat >>"$psqlsrc" <<'SQL'
\endif
\echo VALIDATION
DO $$
BEGIN
 IF pg_temp.unified_count()<>20 THEN
   RAISE EXCEPTION 'unified object contract not met' USING ERRCODE='P1602'; END IF;
 IF NOT has_function_privilege('mnebyvpn_site_auth','public.mnebyvpn_merge_accounts(uuid,uuid)','EXECUTE')
    OR NOT has_function_privilege('mnebyvpn_site_auth','public.mnebyvpn_finalize_handoff(text,text,uuid)','EXECUTE')
    OR NOT has_column_privilege('mnebyvpn_site_auth','public.mnebyvpn_account_handoffs','confirm_hash','INSERT')
    OR has_table_privilege('mnebyvpn_site_auth','public.mnebyvpn_account_pairs','INSERT,UPDATE,DELETE')
    OR has_function_privilege('mnebyvpn_site_auth','public.mnebyvpn_purchase_notice_pair(uuid)','EXECUTE')
    OR EXISTS (SELECT 1 FROM unified_approval_objects o
        JOIN pg_proc f ON f.oid=to_regprocedure('public.'||o.signature)
        CROSS JOIN LATERAL aclexplode(COALESCE(f.proacl,acldefault('f',f.proowner))) a
        WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
    OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname='mnebyvpn_bot' AND
      (NOT has_function_privilege(oid,'public.mnebyvpn_begin_tg_handoff(bigint,text,text,text)','EXECUTE')
       OR has_function_privilege(oid,'public.mnebyvpn_merge_accounts(uuid,uuid)','EXECUTE')))
 THEN RAISE EXCEPTION 'unified role contract not met' USING ERRCODE='P1603'; END IF;
END $$;
\echo COMMITTING
COMMIT;
SQL
if ! timeout 90s "${pg[@]}" <"$psqlsrc" >"$stage/psql.out" 2>"$stage/psql.err"; then
  stage_marker=$(grep -Ex 'BASELINE|MIGRATION_016[2-6]|VALIDATION|COMMITTING' "$stage/psql.out" | tail -n 1 || true)
  sqlstate=$(sed -nE 's/^ERROR:[[:space:]]+([A-Z0-9]{5})[[:space:]]*$/\1/p' "$stage/psql.err" | tail -n 1)
  printf 'UNIFIED_DB_MIGRATIONS=BLOCKED_OR_ROLLED_BACK;STAGE=%s;SQLSTATE=%s\n' "${stage_marker:-UNKNOWN}" "${sqlstate:-UNKNOWN}"
  exit 1
fi
echo 'UNIFIED_DB_MIGRATIONS=VERIFIED;SCHEMA_BACKUP=PRIVATE;FLAGS_UNCHANGED=true;SERVICES_UNCHANGED=true'

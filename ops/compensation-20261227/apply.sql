BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='30s';
SET LOCAL TIME ZONE 'UTC';
SELECT pg_advisory_xact_lock(hashtext('mnebyvpn:compensation:20261227'));
DO $$ BEGIN
 IF current_user <> 'mnebyvpn_stage' OR current_database() <> 'mnebyvpn_stage'
 THEN RAISE EXCEPTION 'wrong database'; END IF;
END $$;
-- Lock only billing tables, in payment order; no network calls inside transaction.
LOCK TABLE orders, entitlements, entitlement_credits IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE IF NOT EXISTS public.service_compensation_grants (
  operation_key text NOT NULL,
  entitlement_id uuid NOT NULL REFERENCES public.entitlements(id) ON DELETE RESTRICT,
  credit_order_id uuid NOT NULL REFERENCES public.orders(id) ON DELETE RESTRICT,
  old_expiry timestamptz NOT NULL,
  new_expiry timestamptz NOT NULL,
  old_credit_duration bigint NOT NULL,
  old_revision bigint NOT NULL,
  new_revision bigint NOT NULL,
  granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(operation_key,entitlement_id),
  CHECK (new_expiry=old_expiry+interval '864000 seconds'),
  CHECK (new_revision=old_revision+1)
);
REVOKE ALL ON public.service_compensation_grants FROM PUBLIC;
-- Positive paid orders with a verified capture OR a recorded owner-attested sale.
CREATE TEMP TABLE eligible_orders ON COMMIT DROP AS
SELECT o.id
FROM orders o
WHERE o.state='PAID' AND o.amount_minor>0
 AND (EXISTS(SELECT 1 FROM provider_captures p WHERE p.order_id=o.id AND p.provider=o.provider)
 OR (o.provider='manual_sale' AND EXISTS(SELECT 1 FROM manual_sales m WHERE m.order_id=o.id AND m.declared_amount_minor=o.amount_minor)))
 AND NOT EXISTS(SELECT 1 FROM web_review_login r WHERE r.account_id=o.account_id);
CREATE TEMP TABLE paid_access ON COMMIT DROP AS
SELECT e.id,e.account_id,e.product,e.state,e.expires_at,e.revision,e.starts_at,
 c.order_id,c.duration_seconds,c.ends_at,c.credit_sequence,
 EXISTS(SELECT 1 FROM eligible_orders p WHERE p.id=c.order_id) AS last_paid
FROM entitlements e
LEFT JOIN LATERAL (
 SELECT c.order_id,c.duration_seconds,c.ends_at,c.credit_sequence
 FROM entitlement_credits c WHERE c.entitlement_id=e.id AND c.refunded_at IS NULL
 ORDER BY c.credit_sequence DESC LIMIT 1
) c ON true
WHERE e.state IN ('ACTIVE','PAID_PENDING_PROVISIONING','PROVISIONING_FAILED','SUSPENDED')
 AND (e.expires_at>clock_timestamp() OR e.expires_at IS NULL)
 AND (EXISTS(SELECT 1 FROM entitlement_credits c JOIN eligible_orders o ON o.id=c.order_id
              WHERE c.entitlement_id=e.id AND c.refunded_at IS NULL)
      OR EXISTS(SELECT 1 FROM eligible_orders o WHERE o.id=e.source_order_id))
 AND NOT EXISTS(SELECT 1 FROM web_review_login r WHERE r.account_id=e.account_id);
SELECT json_build_object('eligible_accounts',count(DISTINCT account_id),'eligible_entitlements',count(*),
 'vpn',count(*) FILTER(WHERE product='vpn'),'dns',count(*) FILTER(WHERE product='smart_dns'),
 'not_started',count(*) FILTER(WHERE expires_at IS NULL OR starts_at IS NULL),
 'ledger_mismatch',count(*) FILTER(WHERE expires_at IS NOT NULL AND (last_paid IS DISTINCT FROM true OR ends_at IS DISTINCT FROM expires_at)),
 'suspended',count(*) FILTER(WHERE state='SUSPENDED')) FROM paid_access;
CREATE TEMP TABLE targets ON COMMIT DROP AS
SELECT * FROM paid_access
WHERE starts_at IS NOT NULL AND expires_at IS NOT NULL AND last_paid AND ends_at=expires_at
 AND duration_seconds BETWEEN 1 AND 314496000
 AND NOT EXISTS(SELECT 1 FROM public.service_compensation_grants WHERE operation_key='vpn_outage_20261227_10d');
DO $$ BEGIN
 IF (SELECT count(*) FROM paid_access)>1000
 THEN RAISE EXCEPTION 'unexpected cohort size'; END IF;
 IF EXISTS(SELECT 1 FROM paid_access WHERE expires_at IS NOT NULL AND starts_at IS NOT NULL
           AND (last_paid IS DISTINCT FROM true OR ends_at IS DISTINCT FROM expires_at OR duration_seconds NOT BETWEEN 1 AND 314496000))
 THEN RAISE EXCEPTION 'paid ledger mismatch; no partial apply'; END IF;
END $$;
INSERT INTO public.service_compensation_grants(operation_key,entitlement_id,credit_order_id,
 old_expiry,new_expiry,old_credit_duration,old_revision,new_revision)
SELECT 'vpn_outage_20261227_10d',id,order_id,expires_at,expires_at+interval '864000 seconds',
 duration_seconds,revision,revision+1 FROM targets;
-- Extend the final remaining paid credit. Record separate reason and exact original
-- values in audit; leave order amount, payment records and order terms intact.
UPDATE entitlement_credits c SET ends_at=t.expires_at+interval '864000 seconds',
 duration_seconds=t.duration_seconds+864000
FROM targets t WHERE c.entitlement_id=t.id AND c.order_id=t.order_id;
UPDATE entitlements e SET expires_at=t.expires_at+interval '864000 seconds',revision=t.revision+1
FROM targets t WHERE e.id=t.id;
INSERT INTO reconcile_outbox(entitlement_id,desired_revision)
SELECT id,revision+1 FROM targets
ON CONFLICT(entitlement_id,desired_revision) DO NOTHING;
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM targets t JOIN entitlements e ON e.id=t.id
    JOIN entitlement_credits c ON c.entitlement_id=t.id AND c.order_id=t.order_id
    WHERE e.expires_at<>t.expires_at+interval '864000 seconds' OR e.revision<>t.revision+1
      OR e.state<>t.state OR c.ends_at<>e.expires_at OR c.duration_seconds<>t.duration_seconds+864000
      OR NOT EXISTS(SELECT 1 FROM reconcile_outbox b WHERE b.entitlement_id=e.id AND b.desired_revision=e.revision))
 THEN RAISE EXCEPTION 'post-write invariant violated'; END IF;
END $$;
SELECT json_build_object('newly_extended', count(*), 'newly_extended_accounts',count(DISTINCT account_id)) FROM targets;
COMMIT;

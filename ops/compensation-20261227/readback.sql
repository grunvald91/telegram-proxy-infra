BEGIN READ ONLY;
SET LOCAL statement_timeout='10s';
SELECT json_build_object('grants',count(*),'accounts',count(DISTINCT e.account_id),
 'vpn',count(*) FILTER(WHERE e.product='vpn'),'dns',count(*) FILTER(WHERE e.product='smart_dns'),
 'expiry_and_credit_match',count(*) FILTER(WHERE e.expires_at=g.new_expiry AND c.ends_at=g.new_expiry AND c.duration_seconds=g.old_credit_duration+864000),
 'outbox_ack',count(*) FILTER(WHERE b.handled_at IS NOT NULL),
 'provisioning_ack',count(*) FILTER(WHERE p.applied_revision>=g.new_revision),
 'all_seconds',bool_and(extract(epoch FROM g.new_expiry-g.old_expiry)=864000))
FROM service_compensation_grants g JOIN entitlements e ON e.id=g.entitlement_id
JOIN entitlement_credits c ON c.entitlement_id=e.id AND c.order_id=g.credit_order_id
LEFT JOIN reconcile_outbox b ON b.entitlement_id=e.id AND b.desired_revision=g.new_revision
LEFT JOIN provisioning_state p ON p.entitlement_id=e.id AND p.adapter=e.product
WHERE g.operation_key='vpn_outage_20261227_10d';
COMMIT;

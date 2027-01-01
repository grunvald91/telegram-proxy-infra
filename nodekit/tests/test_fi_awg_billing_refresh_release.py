import sys
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import fi_awg_billing_refresh_release as release


class BillingRefreshTests(TestCase):
    def test_only_one_module_differs(self):
        old=release.inv.ADVISORY_SOURCE
        new=release.inv.BILLING_REFRESH_SOURCE
        self.assertEqual(set(old),set(new))
        self.assertEqual([p for p in old if old[p]!=new[p]],[release.FILE])

    def test_all_current_subscriptions_required(self):
        with patch.object(release.inv,'fi_subscription_readiness',return_value={
            'ACTIVE_LINKED_ENTITLEMENTS':'4','LINKED_SIGNED_ACKS':'3',
            'LINKED_ACK_POOL_VERIFIED':'3'}):
            self.assertFalse(release.ready())
        with patch.object(release.inv,'fi_subscription_readiness',return_value={
            'ACTIVE_LINKED_ENTITLEMENTS':'4','LINKED_SIGNED_ACKS':'4',
            'LINKED_ACK_POOL_VERIFIED':'4'}):
            self.assertTrue(release.ready())
        with patch.object(release.inv,'fi_subscription_readiness',return_value={
            'ACTIVE_LINKED_ENTITLEMENTS':'0','LINKED_SIGNED_ACKS':'0',
            'LINKED_ACK_POOL_VERIFIED':'0'}):
            self.assertFalse(release.ready())

    def test_no_database_or_web_mutation_and_explicit_rollback(self):
        source=Path(release.__file__).read_text()
        self.assertIn('advisory.load_worker(original,INITIAL)',source)
        self.assertIn('if not ready(): raise pinned.Blocked("subscription coverage regressed")',source)
        for marker in ('UPDATE entitlements','DELETE FROM','web.launch','write_atomic(WORKER_ENV','systemctl enable'):
            self.assertNotIn(marker,source)

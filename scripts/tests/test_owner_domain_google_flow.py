from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch

spec = spec_from_file_location('flow_activation',
                              Path(__file__).resolve().parents[1] / 'mnebydns-owner-google-flow.py')
flow = module_from_spec(spec)
spec.loader.exec_module(flow)


class GoogleFlowActivationTest(unittest.TestCase):
    def test_only_verified_flow_redirect_advances(self):
        result = {'tls': 'verified', 'status': 301, 'redirect_host': 'flow.google.com'}
        with patch.object(flow, 'https_probe', return_value=result) as probe:
            flow.verify_redirect()
        probe.assert_called_once_with('flow.google', flow.RU)
        for change in ({'tls': 'certificate_error'}, {'status': 200}, {'redirect_host': 'other'}):
            with patch.object(flow, 'https_probe', return_value=result | change):
                with self.assertRaisesRegex(RuntimeError, 'REDIRECT_UNVERIFIED'):
                    flow.verify_redirect()

    def test_checkpoint_drift_prevents_queue_or_service_changes(self):
        with (patch.object(flow.owner, 'live_checkpoint_unchanged', return_value=False),
              patch.object(flow.owner, 'sql') as sql, patch.object(flow.owner, 'apply') as apply):
            with self.assertRaisesRegex(RuntimeError, 'CHECKPOINT_DRIFT'):
                flow.activate()
        sql.assert_not_called()
        apply.assert_not_called()

    def test_wrong_redirect_cancels_canary_before_confirming(self):
        waiting = {'status': 'PENDING'}
        canary = {'status': 'CANARY', 'run': '1234567890'}
        with (patch.object(flow.owner, 'RUNID', canary['run']),
              patch.object(flow.owner, 'live_checkpoint_unchanged', return_value=True),
              patch.object(flow.owner, 'sql', side_effect=['', '0']),
              patch.object(flow.owner, 'oracle_canary_check'),
              patch.object(flow.owner, 'apply'),
              patch.object(flow.activation, 'record', side_effect=[waiting, canary]),
              patch.object(flow.activation, 'request_apply', return_value=waiting),
              patch.object(flow.activation, 'request_confirm') as confirm,
              patch.object(flow, 'verify_redirect', side_effect=RuntimeError('FLOW_PUBLIC_TLS_REDIRECT_UNVERIFIED')),
              patch.object(flow, 'cancel') as cancel):
            with self.assertRaisesRegex(RuntimeError, 'REDIRECT_UNVERIFIED'):
                flow.activate()
        cancel.assert_called_once_with(canary)
        confirm.assert_not_called()
